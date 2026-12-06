// Browser stub for node:fs/promises (see node-fs.mjs).
const unavailable = () => { throw new Error("node:fs/promises is not available in the browser"); };
export default { open: unavailable, readFile: unavailable, stat: unavailable, unlink: unavailable, rename: unavailable };
