// Deliberate synthetic defect: returns a wrong priority for all inputs.
process.stdin.resume();
process.stdin.on('end', () => process.stdout.write('{"id":"W-001","title":"Demo","priority":99}\n'));
