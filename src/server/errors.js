export function isExpectedPipeClose(error) {
  const message = String(error?.message ?? error ?? "").toLowerCase();
  if (message.length === 0) return false;
  return (
    message.includes("operation canceled") ||
    message.includes("operation aborted") ||
    message.includes("cancelled") ||
    message.includes("canceled") ||
    message.includes("closed") ||
    message.includes("connection reset") ||
    message.includes("broken pipe") ||
    message.includes("eof")
  );
}

export function logUnexpectedDebug(logger, prefix, error) {
  if (isExpectedPipeClose(error)) return;
  logger?.debug?.(prefix, error?.message ?? error);
}
