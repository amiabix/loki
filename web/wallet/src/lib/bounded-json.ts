/** Bound decoded bytes even when the peer omits Content-Length or sends gzip. */
export async function boundedJson(message: Request | Response, maxBytes: number, signal: AbortSignal) {
  const reader = message.body?.getReader();
  if (!reader) throw new Error("Missing JSON body");
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  try {
    if (Number(message.headers.get("content-length")) > maxBytes) throw new Error("JSON body is too large");
    const decoder = new TextDecoder();
    let bytes = 0;
    let text = "";
    for (;;) {
      signal.throwIfAborted();
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) return JSON.parse(text + decoder.decode());
      bytes += value.byteLength;
      if (bytes > maxBytes) throw new Error("JSON body is too large");
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    signal.removeEventListener("abort", cancel);
    cancel();
    reader.releaseLock();
  }
}
