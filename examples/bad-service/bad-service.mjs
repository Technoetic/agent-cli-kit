// Intentionally defective fixture exercising static controls C01-C07, C09-C15, C19-C24, C27, C28, C31, C34, C35, C36, C38-C52.
// DO NOT copy any pattern from this file into production code.
import crypto from 'node:crypto';
import readline from 'node:readline';

export function badCli(argv, app) {
  if (argv.includes('--api-key')) { // C01
    return argv[argv.indexOf('--api-key') + 1];
  }
  switch (argv[0]) {
    case 'sql': // C02
      return 'raw';
    default:
      break;
  }
  if (argv.includes('--all')) { // C03
    return 'unbounded';
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout }); // C04
  rl.question('Confirm? ', () => rl.close());
  app.post('/v1/agent/ro/orders', () => {}); // C02
}

export function badAuthAndFetch(req, res, db, row, expectedHash, rawToken, pg, Pool) {
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex'); // C05
  if (tokenHash === row.key_digest) { // C06
    console.log(req.headers.authorization); // C23
  }
  const sql = `SELECT * FROM api_keys WHERE token = '${req.headers.authorization}' OFFSET ${req.query.offset}`; // C07, C03
  db.query(sql);

  if (!req.authorized) { return res.status(200).json([]); } // C22

  // Key mint without Cache-Control: no-store (C09)
  if (req.url === '/keys/issue') {
    res.json({ token: 'minted' });
  }

  // Plaintext remote HTTP (C10), query token (C11), redirect: 'follow' + no timeout bound (C12, C36), TLS disabled (C13)
  const badUrl = 'http://api.example.org/v1/orders?api_key=demo'; // C10, C11
  fetch(badUrl, { redirect: 'follow' }); // C12, C36
  const tlsOpts = { rejectUnauthorized: false }; // C13

  // Global pg.types mutation (C14), PGC_SUSET temp_file_limit in Pool options (C15), missing timeout/RO (C19)
  pg.types.setTypeParser(1184, (v) => v); // C14
  const badPool = new Pool({ options: '-c temp_file_limit=32MB' }); // C15, C19

  // Unsigned Base64 cursor (C20), legacy RateLimit r=/t= & 429 missing Retry-After (C21), raw untrusted note (C24)
  const next_cursor = Buffer.from(JSON.stringify({ id: 1 })).toString('base64'); // C20
  res.setHeader('RateLimit', '"default";r=10;t=60'); // C21
  res.writeHead(429, { 'Content-Type': 'application/json' }); // C21
  return { tlsOpts, badPool, next_cursor, operator_note: row.operator_note }; // C24
}

export function fixedSmallPage() {
  const pageSize = 10; // C34
  return pageSize;
}

export async function unboundedCursorLoop(fetchPage, firstCursor) {
  const rows = [];
  let cursor = firstCursor;
  while (true) { // C35
    const page = await fetchPage(cursor);
    rows.push(...page.items);
    cursor = page.next_cursor;
    if (!cursor) break;
  }
  return rows;
}

export const badPg = {
  image: 'postgres:16.4',
  pooler: 'pgbouncer:1.25.0',
  session: "SELECT set_config('app.site', 'x', false)",
  cte: 'WITH moved AS (DELETE FROM app.work_orders RETURNING id) SELECT * FROM moved',
};

export function badLocalAndPayload(httpMod, cp) {
  // C38: wildcard 0.0.0.0 bind and local agent createServer missing Host/Origin checks
  const srv = httpMod.createServer((req, res) => res.end('ok'));
  srv.listen(8787, '0.0.0.0');
  // C39: Python subprocess without -I isolated mode
  cp.spawn('python3', ['helper.py']);
  // C40: sensitive non-credential sequence payload leaked in URL query string
  const seqUrl = 'https://api.example.org/v1/lookup?sequence=MKTAYIAKQRQISFVK';
  return { srv, seqUrl };
}

export function badErrorOutput(err) {
  console.error(err); // C43
  return err.stack; // C43
}

export function badShellInterpolation(cp, fileName) {
  return cp.execSync(`cat ${fileName}`); // C44
}

export function allowlistedPath(requested) {
  const ALLOWED_DIR = '/srv/data'; // C45
  if (requested.startsWith(ALLOWED_DIR)) return requested;
  return null;
}

export function rawEgress(net) {
  return net.connect(25, 'smtp.example.org'); // C46
}

export function badUdsListen(netMod, ready) {
  const udsServer = netMod.createServer(() => {});
  udsServer.listen('/tmp/bad-service.sock', ready); // C47
  return udsServer;
}

export function badMcpWriteHandler(server, deleteRecord) {
  server.setRequestHandler(CallToolRequestSchema, async (req) => { // C48
    if (req.params.name === 'delete_record') return deleteRecord(req.params.arguments);
    return null;
  });
}

export function badPortAndEphemeral(httpMod, cp) {
  const srv = httpMod.createServer((req, res) => res.end('ok'));
  srv.listen(8080, '127.0.0.1'); // C49 hardcoded fixed port
  cp.execFileSync('pkill', ['-f', 'other-agent']); // C49 neighbor process kill
  cp.spawnSync('python3', ['-c', 'print("ephemeral")']); // C50 uncommitted inline script
  return srv;
}

export function badByokAndDelegation(req) {
  console.log('forwarded', req.headers['x-zenodo-token']); // C51 unredacted BYOK header
  return {
    allowed_tools: ['*'], // C52 wildcard delegation
    autoApprove: true, // C52 silent binary auto-approval
  };
}

export function badPgSimpleQueryAndDollarQuote(db, id, roleArg) {
  // C53: unparameterized dynamic simple-query string & fixed dollar-quote DO interpolation
  const q1 = db.query(`SELECT * FROM orders WHERE id = ${id}; DISCARD ALL`);
  const q2 = db.query(`DO $tag$ BEGIN PERFORM set_config('app.role', '${roleArg}', false); END $tag$`);
  return [q1, q2];
}

