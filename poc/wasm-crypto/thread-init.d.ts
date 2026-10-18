/** Requires cross-origin isolation and SharedArrayBuffer. Call after browser init. */
export function initThreadPool(threads: number): Promise<void>;
