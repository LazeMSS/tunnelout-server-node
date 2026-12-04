import http from 'http';
import Debug from 'debug';
import pump from 'pump';
import EventEmitter from 'events';

// The real address of the peer connected to this server (never taken from headers)
function socketIp(req) {
    const sock = req.socket || req.connection;
    let ip = sock ? sock.remoteAddress : null;
    if (!ip) {
        return null;
    }
    // Normalize IPv4-mapped IPv6 addresses (::ffff:1.2.3.4 -> 1.2.3.4)
    if (ip.startsWith('::ffff:') && ip.indexOf('.') !== -1) {
        ip = ip.substring(7);
    }
    return ip;
}

// Append the real client ip as the LAST X-Forwarded-For entry and overwrite X-Real-IP,
// so a client cannot spoof its address towards the tunnel client.
// Returns { ip, xff } with the values that should be sent.
function forwardedHeaders(req) {
    const ip = socketIp(req);
    const existing = req.headers['x-forwarded-for'];
    const xff = ip === null ? existing : existing ? `${existing}, ${ip}` : ip;
    return { ip, xff };
}

// A client encapsulates req/res handling using an agent
//
// If an agent is destroyed, the request handling will error
// The caller is responsible for handling a failed request
class Client extends EventEmitter {
    constructor(options) {
        super();

        const agent = (this.agent = options.agent);
        const id = (this.id = options.id);
        this.authusr = options.authusr;
        this.authpass = options.authpass;
        this.ipAdr = options.ipAdr;
        this.agentName = options.agentName;
        this.lastActivity = Date.now();
        this.connectedAt = Date.now();

        this.last10request = [];

        this.debug = Debug(`lt:Client[${this.id}]`);

        // client is given a grace period in which they can connect before they are _removed_
        this.graceTimeout = setTimeout(() => {
            this.close();
        }, 5000).unref();

        agent.on('online', () => {
            this.debug('client online %s', id);
            clearTimeout(this.graceTimeout);
        });

        agent.on('offline', () => {
            this.debug('client offline %s', id);

            // if there was a previous timeout set, we don't want to double trigger
            clearTimeout(this.graceTimeout);

            // client is given a grace period in which they can re-connect before they are _removed_
            this.graceTimeout = setTimeout(() => {
                this.close();
            }, 5000).unref();
        });

        // TODO(roman): an agent error removes the client, the client needs to re-connect?
        // how does a client realize they need to re-connect vs some random client being assigned same port?
        agent.once('error', (err) => {
            console.error(err);
            this.close();
        });
    }

    stats() {
        let stats = this.agent.stats();
        stats['last10request'] = this.last10request;
        stats['lastActivity'] = this.lastActivity;
        return stats;
    }

    getAuthUsr() {
        return this.authusr;
    }

    getAuthPass() {
        return this.authpass;
    }

    getAuthInfo() {
        if (this.authusr == null || this.authpass == null) {
            return null;
        } else {
            return { usr: this.authusr, pass: this.authpass };
        }
    }

    close() {
        this.debug('Client closed');
        clearTimeout(this.graceTimeout);
        this.agent.destroy();
        this.emit('close');
    }

    handleRequest(req, res) {
        this.lastActivity = Date.now();
        this.debug('> %s', req.url);

        const { ip, xff } = forwardedHeaders(req);
        let requestLog = { url: req.url, ip: ip, reqTime: Date.now(), method: req.method, headers: { ...req.headers } };

        // Always pass on the real client ip: append to X-Forwarded-For and overwrite X-Real-IP
        if (xff) {
            req.headers['x-forwarded-for'] = xff;
        }
        if (ip !== null) {
            req.headers['x-real-ip'] = ip;
        } else {
            delete req.headers['x-real-ip'];
        }

        const opt = {
            path: req.url,
            agent: this.agent,
            method: req.method,
            headers: req.headers
        };

        const clientReq = http.request(opt, (clientRes) => {
            this.debug('< %s', req.url);
            // write response code and headers
            res.writeHead(clientRes.statusCode, clientRes.headers);

            requestLog['statusCode'] = clientRes.statusCode;
            this.last10request.unshift(requestLog);
            this.last10request = this.last10request.slice(0, 10);

            // using pump is deliberate - see the pump docs for why
            pump(clientRes, res);
        });

        // this can happen when underlying agent produces an error
        // in our case we 504 gateway error this?
        // if we have already sent headers?
        clientReq.once('error', (err) => {
            if (err.code === 'ECONNRESET' || err.code === 'ETIMEDOUT' || err.message === 'closed' || err.code === 'HPE_INVALID_CONSTANT' || err.code === 'EHOSTUNREACH') {
                return;
            }
            console.error(err);
            // TODO(roman): if headers not sent - respond with gateway unavailable
        });

        // using pump is deliberate - see the pump docs for why
        pump(req, clientReq);
    }

    handleUpgrade(req, socket) {
        this.lastActivity = Date.now();
        this.debug('> [up] %s', req.url);
        socket.once('error', (err) => {
            // These client side errors can happen if the client dies while we are reading
            // We don't need to surface these in our logs.
            if (err.code == 'ECONNRESET' || err.code == 'ETIMEDOUT' || err.code === 'EHOSTUNREACH') {
                return;
            }
            console.error(err);
        });

        const { ip, xff } = forwardedHeaders(req);
        let requestLog = { url: req.url, ip: ip, reqTime: Date.now(), method: req.method, headers: req.headers };
        this.last10request.unshift(requestLog);
        this.last10request = this.last10request.slice(0, 10);

        this.agent.createConnection({}, (err, conn) => {
            this.debug('< [up] %s', req.url);
            // any errors getting a connection mean we cannot service this request
            if (err) {
                if (err.message !== 'closed') {
                    console.error(err);
                }
                socket.end();
                return;
            }

            // socket met have disconnected while we waiting for a socket
            if (!socket.readable || !socket.writable) {
                conn.destroy();
                socket.end();
                return;
            }

            // websocket requests are special in that we simply re-create the header info
            // then directly pipe the socket data
            // avoids having to rebuild the request and handle upgrades via the http client
            const arr = [`${req.method} ${req.url} HTTP/${req.httpVersion}`];
            for (let i = 0; i < req.rawHeaders.length - 1; i += 2) {
                // Drop client supplied forwarding headers, they are re-added below (header names are case-insensitive)
                const name = req.rawHeaders[i].toLowerCase();
                if (name === 'x-forwarded-for' || name === 'x-real-ip') {
                    continue;
                }
                arr.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
            }
            if (xff) {
                arr.push(`X-Forwarded-For: ${xff}`);
            }
            if (ip !== null) {
                arr.push(`X-Real-IP: ${ip}`);
            }

            arr.push('');
            arr.push('');

            // using pump is deliberate - see the pump docs for why
            pump(conn, socket);
            pump(socket, conn);
            conn.write(arr.join('\r\n'));
        });
    }
}

export default Client;
