import { HEADER_SIZE, MAX_FRAME_PAYLOAD_SIZE } from "./constants.js";

export function encodeFrame(command, streamId, data = new Uint8Array(0)) {
  if (data.byteLength > MAX_FRAME_PAYLOAD_SIZE) {
    throw new Error(`AnyTLS frame payload too large: ${data.byteLength}`);
  }
  const frame = new Uint8Array(HEADER_SIZE + data.byteLength);
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  view.setUint8(0, command);
  view.setUint32(1, streamId >>> 0, false);
  view.setUint16(5, data.byteLength, false);
  frame.set(data, HEADER_SIZE);
  return frame;
}

export function decodeHeader(header) {
  if (header.byteLength !== HEADER_SIZE) {
    throw new Error(`invalid AnyTLS header size: ${header.byteLength}`);
  }
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  return {
    command: view.getUint8(0),
    streamId: view.getUint32(1, false),
    length: view.getUint16(5, false),
  };
}
