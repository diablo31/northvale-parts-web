const http = require('http')
const fs = require('fs')
const crypto = require('crypto')

const BASE = 'http://localhost:18443'
const NAME = '@northvale/cachetest'
const tgz = fs.readFileSync('northvale-cachetest-1.0.0.tgz')

http.createServer((req, res) => {
  const path = decodeURIComponent(req.url)
  if (path.endsWith('.tgz')) {
    res.writeHead(200, { 'content-type': 'application/octet-stream' })
    return res.end(tgz)
  }
  if (path !== '/' + NAME) {
    res.writeHead(404, { 'content-type': 'application/json' })
    return res.end('{}')
  }
  res.writeHead(200, { 'content-type': 'application/json', vary: 'Authorization' })
  res.end(JSON.stringify({
    name: NAME,
    'dist-tags': { latest: '1.0.0' },
    versions: {
      '1.0.0': {
        name: NAME,
        version: '1.0.0',
        dist: {
          tarball: BASE + '/' + NAME + '/-/cachetest-1.0.0.tgz',
          integrity: 'sha512-' + crypto.createHash('sha512').update(tgz).digest('base64'),
        },
      },
    },
  }))
}).listen(18443, '127.0.0.1')
