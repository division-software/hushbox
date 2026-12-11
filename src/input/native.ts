import { run, which } from "../util.js";

/**
 * Native masked password dialogs. Text shown in the dialog is passed as
 * arguments (never interpolated into a script), so names and descriptions
 * cannot inject code.
 */

const JXA_PROMPT = `
function run(argv) {
  const app = Application.currentApplication();
  app.includeStandardAdditions = true;
  app.activate();
  try {
    const r = app.displayDialog(argv[1], {
      withTitle: argv[0], defaultAnswer: "", hiddenAnswer: true,
      buttons: ["Cancel", "Save"], defaultButton: "Save", cancelButton: "Cancel",
      withIcon: "note"
    });
    return "OK:" + r.textReturned;
  } catch (e) { return "CANCEL:"; }
}`;

const JXA_CHOOSE = `
function run(argv) {
  const app = Application.currentApplication();
  app.includeStandardAdditions = true;
  app.activate();
  const items = argv.slice(2);
  const r = app.chooseFromList(items, { withTitle: argv[0], withPrompt: argv[1], defaultItems: [items[0]] });
  return r === false ? "" : r[0];
}`;

export async function nativeAvailable(): Promise<boolean> {
  if (process.platform === "darwin") return true;
  if (process.platform === "linux" && (process.env.DISPLAY || process.env.WAYLAND_DISPLAY)) {
    return Boolean((await which("zenity")) || (await which("kdialog")));
  }
  return false;
}

export async function nativePrompt(title: string, message: string): Promise<string | null> {
  if (process.platform === "darwin") {
    const r = await run("osascript", ["-l", "JavaScript", "-e", JXA_PROMPT, title, message], { timeoutMs: 600_000 });
    const out = r.stdout.replace(/\n$/, "");
    return out.startsWith("OK:") ? out.slice(3) : null;
  }
  if (await which("zenity")) {
    const r = await run("zenity", ["--password", "--title", `${title} — ${message}`], { timeoutMs: 600_000 });
    return r.code === 0 ? r.stdout.replace(/\n$/, "") : null;
  }
  if (await which("kdialog")) {
    const r = await run("kdialog", ["--title", title, "--password", message], { timeoutMs: 600_000 });
    return r.code === 0 ? r.stdout.replace(/\n$/, "") : null;
  }
  throw new Error("No native dialog available");
}

export async function nativeChoose(title: string, prompt: string, options: string[], signal?: AbortSignal): Promise<string | null> {
  if (options.length <= 1) return options[0] ?? null;
  if (process.platform === "darwin") {
    const r = await run("osascript", ["-l", "JavaScript", "-e", JXA_CHOOSE, title, prompt, ...options], {
      timeoutMs: 600_000,
      signal,
    });
    return r.stdout.trim() || null;
  }
  if (await which("zenity")) {
    const r = await run("zenity", ["--list", "--title", title, "--text", prompt, "--column", "Destination", ...options]);
    return r.code === 0 ? r.stdout.trim() : null;
  }
  return options[0];
}
