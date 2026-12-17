import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { password, select } from "@inquirer/prompts";
import { loadConfig, destinationLabel } from "./config.js";
import { createHushboxServer, VERSION } from "./server.js";
import { storeSecret, readIndex } from "./backends/index.js";
import { assertSecretName } from "./util.js";

const HELP = `hushbox ${VERSION} — masked secret input for AI agents

Usage:
  hushbox init                 Setup wizard: pick destinations, add to Claude
  hushbox serve                Run the MCP server on stdio (what Claude launches)
  hushbox agent                Connect to your relay Worker (claude.ai / phone)
  hushbox approve CODE         Approve a connector sign-in shown on the authorize page
  hushbox set NAME [--to ID]   Enter a secret in this terminal (masked) and store it
  hushbox list                 Show what was stored where (names only)
  hushbox doctor               Check each destination is reachable
  hushbox reveal setup         Let Claude show you stored secrets in a card (PIN-protected)
  hushbox reveal off|unlock    Turn showing off / clear a wrong-PIN lockout
  hushbox reveal log           Recent reveal requests (names only)
  hushbox install              Add the MCP server to Claude Desktop / Claude Code
`;

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  switch (cmd) {
    case undefined:
      if (!process.stdin.isTTY) return serve(); // launched by an MCP client
      console.log(HELP);
      return;
    case "serve":
      return serve();
    case "agent":
      return (await import("./agent.js")).runAgent(loadConfig());
    case "approve": {
      if (!rest[0]) throw new Error("Usage: hushbox approve CODE");
      console.log(await (await import("./agent.js")).approveViaSocket(rest[0]));
      return;
    }
    case "init":
      return (await import("./wizard.js")).runWizard();
    case "install":
      return (await import("./wizard.js")).offerClientInstall();
    case "doctor":
      return (await import("./wizard.js")).doctor();
    case "list": {
      const idx = readIndex();
      if (!idx.length) console.log("Nothing stored yet.");
      for (const e of idx) console.log(`${e.name}\t${e.reference}\t${e.updatedAt}`);
      return;
    }
    case "reveal": {
      const sub = rest[0];
      if (sub === "setup") return (await import("./wizard.js")).setupReveal();
      if (sub === "unlock") {
        (await import("./reveal.js")).resetRevealLock();
        console.log("✓ Reveal lockout cleared.");
        return;
      }
      if (sub === "off") {
        const { saveConfig } = await import("./config.js");
        const cfg = loadConfig();
        saveConfig({ ...cfg, reveal: { ...cfg.reveal, enabled: false } });
        console.log("✓ Showing secrets is off. Restart the hushbox server/agent to apply.");
        return;
      }
      if (sub === "log") {
        for (const l of (await import("./reveal.js")).readAudit(50)) console.log(l);
        return;
      }
      throw new Error("Usage: hushbox reveal setup|off|unlock|log");
    }
    case "set":
      return setInteractive(rest);
    case "-v":
    case "--version":
      console.log(VERSION);
      return;
    default:
      console.log(HELP);
      process.exitCode = cmd === "help" || cmd === "--help" || cmd === "-h" ? 0 : 1;
  }
}

async function serve() {
  const cfg = loadConfig();
  const { server } = createHushboxServer(cfg);
  await server.connect(new StdioServerTransport());
  // stdout is the protocol channel; diagnostics go to stderr only.
  process.stderr.write(`hushbox ${VERSION} ready (${Object.keys(cfg.destinations).length} destinations)\n`);
}

async function setInteractive(args: string[]) {
  const name = args[0];
  if (!name) throw new Error("Usage: hushbox set NAME [--to DESTINATION]");
  assertSecretName(name);
  const cfg = loadConfig();
  const toIdx = args.indexOf("--to");
  const destId =
    toIdx >= 0
      ? args[toIdx + 1]
      : Object.keys(cfg.destinations).length > 1
        ? await select({
            message: "Save to",
            default: cfg.defaultDestination,
            choices: Object.entries(cfg.destinations).map(([id, d]) => ({ name: destinationLabel(id, d), value: id })),
          })
        : cfg.defaultDestination;
  const dest = cfg.destinations[destId];
  if (!dest) throw new Error(`Unknown destination ${destId}`);
  const value = await password({ message: `${name}:`, mask: "*" });
  if (cfg.requireConfirmation) {
    const again = await password({ message: "Again:", mask: "*" });
    if (again !== value) throw new Error("Values don't match.");
  }
  const r = await storeSecret(destId, dest, { name, value });
  console.log(`✓ ${name} → ${r.reference}${r.note ? ` (${r.note})` : ""}`);
}

main().catch((e) => {
  if (e?.name === "ExitPromptError") return;
  console.error(`hushbox: ${e?.message ?? e}`);
  process.exit(1);
});
