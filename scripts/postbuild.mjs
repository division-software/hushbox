import { readFileSync, writeFileSync, chmodSync } from "node:fs";
const f = "dist/cli.js";
const src = readFileSync(f, "utf8");
if (!src.startsWith("#!")) writeFileSync(f, "#!/usr/bin/env node\n" + src);
chmodSync(f, 0o755);
