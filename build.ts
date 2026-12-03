import dts from "bun-plugin-dts";
import { Logger } from "@rabbit-company/logger";
import fs from "fs/promises";

const logger = new Logger();

await fs.rm("./module", { recursive: true, force: true });

logger.info("Start building module...");
const moduleBuild = await Bun.build({
	entrypoints: ["./src/curve448.ts"],
	outdir: "./module",
	target: "browser",
	format: "esm",
	naming: { entry: "[name].js" },
	plugins: [dts({ output: { noBanner: true }, compilationOptions: { preferredConfigPath: "./tsconfig.build.json" } })],
});
if (!moduleBuild.success) throw new AggregateError(moduleBuild.logs, "Building the module failed");
logger.info("Building module complete");
