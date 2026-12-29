//#region src/server/paramHeaderSources.ts
const sources = /* @__PURE__ */ new WeakMap();
function registerParamHeaderSource(mcp, methods, resolve) {
	const lookups = sources.get(mcp) ?? /* @__PURE__ */ new Map();
	for (const method of methods) lookups.set(method, resolve);
	sources.set(mcp, lookups);
}
function paramHeaderSchemaFor(mcp, method, name) {
	return sources.get(mcp)?.get(method)?.(name);
}

//#endregion
//#region src/server/streamingMethods.ts
const streamingMethods = /* @__PURE__ */ new WeakMap();
function markStreamingMethod(server, method) {
	const methods = streamingMethods.get(server) ?? /* @__PURE__ */ new Set();
	methods.add(method);
	streamingMethods.set(server, methods);
}
function isStreamingMethod(server, method) {
	return streamingMethods.get(server)?.has(method) === true;
}

//#endregion
export { registerParamHeaderSource as i, markStreamingMethod as n, paramHeaderSchemaFor as r, isStreamingMethod as t };
//# sourceMappingURL=streamingMethods-ChG-KaUV.mjs.map