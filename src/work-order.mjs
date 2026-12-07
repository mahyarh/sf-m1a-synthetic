// Synthetic baseline intentionally not the finished implementation.
process.stdin.resume();
process.stdin.on('end', () => { process.stderr.write('INVALID_WORK_ORDER\n'); process.exitCode=2; });
