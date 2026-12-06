// Browser stub for node:fs, only so client/src/journal.mjs (JsonFileStore, unused here) can load.
const unavailable = () => { throw new Error("node:fs is not available in the browser"); };
export default { promises: {}, open: unavailable };
export const promises = {};
