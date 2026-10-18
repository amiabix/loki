/** Browser builds require initialization before any crypto call. */
export default function init(input?: URL | Request | Response | BufferSource | WebAssembly.Module): Promise<unknown>;
export function initSync(module: BufferSource | WebAssembly.Module): unknown;
