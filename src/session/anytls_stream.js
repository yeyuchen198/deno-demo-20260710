import { MAX_FRAME_PAYLOAD_SIZE } from "../protocol/constants.js";

export class AnyTlsStream {
  constructor(id, session) {
    this.id = id;
    this.session = session;
    this.localClosed = false;
    this.remoteClosed = false;
    this.error = null;
    this._readController = null;
    this._closedPromise = new Promise((resolve) => {
      this._resolveClosed = resolve;
    });
    this.readable = new ReadableStream({
      start: (controller) => {
        this._readController = controller;
      },
      cancel: () => {
        this.close();
      },
    });
  }

  get closed() {
    return this.localClosed || this.remoteClosed || this.session.closed;
  }

  get closedPromise() {
    return this._closedPromise;
  }

  async write(data) {
    if (this.localClosed || this.session.closed) {
      throw new Error("AnyTLS stream is closed");
    }
    for (let offset = 0; offset < data.byteLength; offset += MAX_FRAME_PAYLOAD_SIZE) {
      await this.session.sendDataFrame(
        this.id,
        data.slice(offset, Math.min(offset + MAX_FRAME_PAYLOAD_SIZE, data.byteLength)),
      );
    }
  }

  async close() {
    if (this.localClosed) return;
    this.localClosed = true;
    await this.session.closeStream(this.id, true);
    this._finishReadable();
  }

  closeLocally(error = null) {
    if (this.remoteClosed) return;
    this.remoteClosed = true;
    this.error = error;
    this._finishReadable(error);
  }

  receiveData(data) {
    if (this.remoteClosed || !this._readController) return;
    this._readController.enqueue(data);
  }

  async handshakeSuccess() {
    await this.session.reportHandshakeSuccess(this.id);
  }

  async handshakeFailure(error) {
    await this.session.reportHandshakeFailure(this.id, error);
  }

  _finishReadable(error = null) {
    if (!this._readController) return;
    try {
      if (error) {
        this._readController.error(error);
      } else {
        this._readController.close();
      }
    } catch {
      // The stream may already be closed by cancellation.
    }
    this._readController = null;
    this._resolveClosed();
  }
}
