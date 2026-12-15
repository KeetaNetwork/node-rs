// Checks that the browser package zeroes heap blocks as it frees them, and makes a separate instance per instantiate().
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { randomBytes } from "node:crypto"

const pkg = new URL("../pkg/", import.meta.url)
const { instantiate } = await import(new URL("keetanetwork_shielded_wasm.js", pkg))
const compiled = new WebAssembly.Module(readFileSync(new URL("keetanetwork_shielded_wasm_bg.wasm", pkg)))

function holds(memory, needle) {
	return(Buffer.from(memory.buffer).indexOf(needle) >= 0)
}

const instance = instantiate(compiled)
// A buffer the module copies into its heap, fails to parse and frees, with no copy on its stack.
const secret = randomBytes(4096)
assert.throws(() => instance.Tree.fromBytes(secret))
assert.equal(holds(instance.memory, secret.subarray(1024, 1088)), false, "a freed heap block still holds its bytes")

const other = instantiate(compiled)
assert.notEqual(other.memory, instance.memory)
assert.equal(other.version(), instance.version())
instance.release()
assert.throws(() => instance.version())
assert.equal(other.configHash().length, 32)
process.stdout.write("keetanetwork-shielded-wasm: freed blocks are zeroed, instances are separate\n")
