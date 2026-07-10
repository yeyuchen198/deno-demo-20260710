import { concatBytes } from "../utils/bytes.js";

export class ChunkReader {
  constructor(readable) {
    this.reader = readable.getReader();
    this.buffer = new Uint8Array(0);
    this.closed = false;
  }

  async read() {
    if (this.buffer.byteLength > 0) {
      const out = this.buffer;
      this.buffer = new Uint8Array(0);
      return out;
    }
    const result = await this.reader.read();
    if (result.done) {
      this.closed = true;
      return null;
    }
    return result.value;
  }

  async readExact(length) {
    if (length === 0) return new Uint8Array(0);
    const chunks = [];
    let remaining = length;

    if (this.buffer.byteLength > 0) {
      const take = Math.min(this.buffer.byteLength, remaining);
      chunks.push(this.buffer.slice(0, take));
      this.buffer = this.buffer.slice(take);
      remaining -= take;
    }

    while (remaining > 0) {
      const result = await this.reader.read();
      if (result.done) {
        this.closed = true;
        throw new Error(`unexpected EOF while reading ${length} bytes`);
      }
      const chunk = result.value;
      if (chunk.byteLength <= remaining) {
        chunks.push(chunk);
        remaining -= chunk.byteLength;
      } else {
        chunks.push(chunk.slice(0, remaining));
        this.buffer = chunk.slice(remaining);
        remaining = 0;
      }
    }

    return chunks.length === 1 ? chunks[0] : concatBytes(chunks);
  }

  releaseLock() {
    this.reader.releaseLock();
  }

  async cancel(reason) {
    await this.reader.cancel(reason);
  }
}
