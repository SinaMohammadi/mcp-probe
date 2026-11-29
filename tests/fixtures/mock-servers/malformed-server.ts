// Intentionally writes non-JSON / malformed protocol bytes to stdout
process.stdout.write('NOT-VALID-JSON-RPC\n{broken json\n');
setTimeout(() => {
  process.exit(0);
}, 200);
