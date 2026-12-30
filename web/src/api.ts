export interface Answer {
  ok: boolean;
  exit: number;
  document: Record<string, unknown> | null;
  stdout: string;
  stderr: string;
}

export interface InvokeOptions {
  stdin?: string;
  password?: string;
}

export class ApiError extends Error {
  readonly doc: Record<string, unknown>;
  constructor(message: string, doc: Record<string, unknown>) {
    super(message);
    this.name = "ApiError";
    this.doc = doc;
  }
}

export const TOKEN = new URLSearchParams(window.location.search).get("t") ?? "";

interface DesktopChannel {
  postMessage(frame: {path: string; body: unknown}): Promise<Record<string, unknown>>;
}

const channel = (window as Window & { webkit?: {messageHandlers?: {keyspout?: DesktopChannel}} })
  .webkit?.messageHandlers?.keyspout;
export const desktop = location.protocol === "file:" && channel !== undefined;

export async function api(path: string, body: unknown): Promise<Record<string, unknown>> {
  if (desktop && channel) {
    const reply = await channel.postMessage({path, body: body ?? {}});
    if (typeof reply["error"] === "string" || (reply["ok"] === false && path !== "/api/invoke")) {
      throw new ApiError(String(reply["error"] || reply["stderr"] || "Operation refused"), reply);
    }
    return reply;
  }
  const res = await fetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${TOKEN}`,
    },
    body: JSON.stringify(body ?? {}),
  });
  let doc: Record<string, unknown> = {};
  try {
    const parsed: unknown = await res.json();
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      doc = parsed as Record<string, unknown>;
    }
  } catch {
    // An empty or non-JSON response still carries the HTTP status.
  }
  if (!res.ok) {
    const stderr = typeof doc["stderr"] === "string" ? doc["stderr"] : "";
    const error = typeof doc["error"] === "string" ? doc["error"] : "";
    throw new ApiError(stderr || error || `HTTP ${res.status}`, doc);
  }
  return doc;
}

export async function invoke(args: string[], opts: InvokeOptions = {}): Promise<Answer> {
  const body: Record<string, unknown> = { args };
  if (opts.stdin !== undefined) body["stdin"] = opts.stdin;
  if (opts.password !== undefined) body["password"] = opts.password;
  const raw = await api("/api/invoke", body);
  const document = raw["document"];
  return {
    ok: Boolean(raw["ok"]),
    exit: typeof raw["exit"] === "number" ? raw["exit"] : 1,
    document:
      document !== null && typeof document === "object" && !Array.isArray(document)
        ? (document as Record<string, unknown>)
        : null,
    stdout: typeof raw["stdout"] === "string" ? raw["stdout"] : "",
    stderr: typeof raw["stderr"] === "string" ? raw["stderr"] : "",
  };
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

export function splitCommand(text: string): string[] {
  const raw = text.match(/"[^"]*"|'[^']*'|\S+/g);
  if (!raw) return [];
  return raw.map((part) => {
    if (
      part.length >= 2 &&
      ((part.startsWith('"') && part.endsWith('"')) ||
        (part.startsWith("'") && part.endsWith("'")))
    ) {
      return part.slice(1, -1);
    }
    return part;
  });
}

export function fmtTime(value: unknown): string {
  if (value === null || value === undefined || value === "") return "-";
  const n = Number(value);
  if (!Number.isFinite(n)) return String(value);
  const ms = n < 1e12 ? n * 1000 : n;
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
}

export function asArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}
