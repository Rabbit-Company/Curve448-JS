const wasm = await Bun.file("./pkg/curve448_wasm_bg.wasm").bytes();

const glue = await Bun.file("./pkg/curve448_wasm.js").text();
const typed = glue.includes("@ts-self-types") ? glue : `/* @ts-self-types="./curve448_wasm.d.ts" */\n${glue}`;

await Bun.write("./src/curve448_wasm.js", typed);
await Bun.write("./src/curve448_wasm.d.ts", Bun.file("./pkg/curve448_wasm.d.ts"));
await Bun.write("./src/curve448_wasm_base64.ts", `export default "${Buffer.from(wasm).toString("base64")}";\n`);
