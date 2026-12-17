import type { Destination } from "../config.js";
import { redact, run, which } from "../util.js";
import type { Backend } from "./types.js";

type Mac = Extract<Destination, { type: "macos-keychain" }>;
type Lin = Extract<Destination, { type: "libsecret" }>;

/**
 * macOS: `security -i` reads commands from stdin, and `-X` takes the password as
 * hex, so the value never appears in argv and needs no shell quoting.
 */
export const macKeychainBackend: Backend<Mac> = {
  type: "macos-keychain",
  async store(dest, req) {
    if (process.platform !== "darwin") throw new Error("macOS Keychain is only available on macOS.");
    const hex = Buffer.from(req.value, "utf8").toString("hex");
    const label = `${dest.service}: ${req.name}`.replace(/"/g, "'");
    const comment = (req.description ?? "Stored by hushbox").replace(/"/g, "'").slice(0, 200);
    const cmd = `add-generic-password -U -a "${req.name}" -s "${dest.service}" -l "${label}" -j "${comment}" -X ${hex}\n`;
    const r = await run("/usr/bin/security", ["-i"], { stdin: cmd });
    if (r.code !== 0 || /error|SecKeychain/i.test(r.stderr)) {
      throw new Error(`Keychain write failed: ${redact(r.stderr || r.stdout, req.value)}`);
    }
    return {
      reference: `keychain:${dest.service}/${req.name}`,
      note: `read with: security find-generic-password -s ${dest.service} -a ${req.name} -w`,
    };
  },
  async read(dest, name) {
    const r = await run("/usr/bin/security", ["find-generic-password", "-s", dest.service, "-a", name, "-w"]);
    if (r.code !== 0) throw new Error(`${name} is not in the keychain (service ${dest.service}).`);
    return r.stdout.replace(/\n$/, "");
  },
  async check() {
    if (process.platform !== "darwin") return { ok: false, message: "not macOS" };
    return { ok: true, message: "login keychain" };
  },
};

/** Linux: `secret-tool store` reads the secret from stdin. */
export const libsecretBackend: Backend<Lin> = {
  type: "libsecret",
  async store(dest, req) {
    const r = await run(
      "secret-tool",
      ["store", "--label", `${dest.service}: ${req.name}`, "service", dest.service, "account", req.name],
      { stdin: req.value },
    );
    if (r.code !== 0) throw new Error(`secret-tool failed: ${redact(r.stderr, req.value)}`);
    return {
      reference: `libsecret:${dest.service}/${req.name}`,
      note: `read with: secret-tool lookup service ${dest.service} account ${req.name}`,
    };
  },
  async read(dest, name) {
    const r = await run("secret-tool", ["lookup", "service", dest.service, "account", name]);
    if (r.code !== 0) throw new Error(`${name} is not in the keyring.`);
    return r.stdout.replace(/\n$/, "");
  },
  async check() {
    return (await which("secret-tool"))
      ? { ok: true, message: "secret-tool found" }
      : { ok: false, message: "secret-tool not found (install libsecret-tools)" };
  },
};
