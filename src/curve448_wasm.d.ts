/* tslint:disable */
/* eslint-disable */

export function ed448_public_key(secret: Uint8Array | number[]): Uint8Array;

export function ed448_sign(secret: Uint8Array | number[], message: Uint8Array | number[], context: Uint8Array | number[]): Uint8Array;

export function ed448_verify(
	_public: Uint8Array | number[],
	message: Uint8Array | number[],
	context: Uint8Array | number[],
	signature: Uint8Array | number[],
): boolean;

export function x448_public_key(secret: Uint8Array | number[]): Uint8Array;

export function x448_shared_secret(secret: Uint8Array | number[], _public: Uint8Array | number[]): Uint8Array;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
	readonly memory: WebAssembly.Memory;
	readonly ed448_public_key: (a: number, b: number) => [number, number, number, number];
	readonly ed448_sign: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
	readonly ed448_verify: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => number;
	readonly x448_public_key: (a: number, b: number) => [number, number, number, number];
	readonly x448_shared_secret: (a: number, b: number, c: number, d: number) => [number, number, number, number];
	readonly __wbindgen_externrefs: WebAssembly.Table;
	readonly __wbindgen_malloc: (a: number, b: number) => number;
	readonly __wbindgen_free: (a: number, b: number, c: number) => void;
	readonly __externref_table_dealloc: (a: number) => void;
	readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init(module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
