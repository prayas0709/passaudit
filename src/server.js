'use strict';

/**
 * PassAudit HTTP server: static UI + JSON API + HTML report endpoint.
 * Zero dependencies, Node 18+. Passwords are never logged or stored.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { analyze, audit } = require('./analyzer');
const { buildReport } = require('./report');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_BODY_BYTES = 512 * 1024;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

function send(res, status, body, headers = {}) {
  const isObj = typeof body === 'object' && body !== null && !Buffer.isBuffer(body);
  const payload = isObj ? JSON.stringify(body) : body;
  res.writeHead(status, {
    'Content-Type': isObj ? 'application/json; charset=utf-8' : headers['Content-Type'] || 'text/plain; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(payload);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        const err = new Error('request body too large');
        err.status = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        const err = new Error('request body must be valid JSON');
        err.status = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(req, res, urlPath) {
  let rel = urlPath === '/' ? '/index.html' : urlPath;
  const filePath = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!filePath.startsWith(PUBLIC_DIR)) return send(res, 403, 'forbidden');
  fs.readFile(filePath, (err, data) => {
    if (err) return send(res, 404, 'not found');
    send(res, 200, data, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream' });
  });
}

function createServer() {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    try {
      if (req.method === 'GET' && url.pathname === '/api/health') {
        return send(res, 200, { status: 'ok', service: 'passaudit' });
      }
      if (req.method === 'GET' && url.pathname === '/api/common-count') {
        const { COMMON_PASSWORDS } = require('./analyzer');
        return send(res, 200, { count: COMMON_PASSWORDS.size });
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/analyze') {
        const body = await readBody(req);
        return send(res, 200, analyze(body.password));
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/audit') {
        const body = await readBody(req);
        return send(res, 200, audit(body.passwords));
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/report') {
        const body = await readBody(req);
        const result = audit(body.passwords);
        const html = buildReport(result, { organization: body.organization });
        return send(res, 200, html, { 'Content-Type': 'text/html; charset=utf-8' });
      }
      if (req.method === 'GET') return serveStatic(req, res, url.pathname);
      const API_PATHS = ['/api/health', '/api/common-count', '/api/v1/analyze', '/api/v1/audit', '/api/v1/report'];
      if (API_PATHS.includes(url.pathname)) return send(res, 405, 'method not allowed');
      send(res, 404, 'not found');
    } catch (err) {
      // Never include the password or request body in an error response or log.
      send(res, err.status || 500, { error: err.status ? err.message : 'internal error' });
    }
  });
}

if (require.main === module) {
  const port = Number(process.env.PORT || 8080);
  createServer().listen(port, () => {
    console.log(`PassAudit listening on http://localhost:${port}`);
  });
}

module.exports = { createServer };
