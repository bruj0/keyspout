import { BitwardenImport } from "./BitwardenImport";
import { useEffect, useRef, useState, type ReactElement } from "react";
import {
  Archive, FolderOpen,
  Eye, EyeOff, Pencil, Plus, Trash2, Bot, ChevronRight,
  Clock,
  Download,
  Inbox,
  KeyRound,
  LayoutDashboard,
  Lock,
  RefreshCw,
  Settings,
  ShieldCheck,
  UsersRound,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ApiError, desktop, api, asArray, errorMessage, fmtTime, invoke, type Answer } from "./api";

type View = "overview" | "requests" | "agents" | "secrets" | "import" | "recovery" | "maintenance";

interface CacheInfo {
  supported: boolean;
  enabled: boolean;
  minutes: number;
  expires_at: number | null;
  remaining_secs: number | null;
  default_minutes: number;
  max_minutes: number;
}

interface LastDecision {
  request_id?: string;
  action?: string;
  outcome?: string;
  existing?: boolean;
  agent?: string;
  share_ref?: string;
  expires_at?: number;
  uses?: number;
  token_file?: string;
  decision_file?: string;
}

interface SessionInfo {
  role: string;
  locked: boolean;
  cache: CacheInfo;
  last_decision: LastDecision | null;
}

interface PendingRequest {
  request_id: string;
  agent: string;
  secret_name: string;
  expires_at: number;
  uses: number;
  request_digest: string;
  recipient_key_id?: string;
  recipient_fingerprint?: string;
  request_key_id?: string;
  request_fingerprint?: string;
  review_pending?: boolean;
}

interface ReviewDoc {
  review_id: string;
  review_digest: string;
  request_id: string;
  request_digest: string;
  request_nonce: string;
  secret_name: string;
  agent: string;
  recipient_key_id: string;
  recipient_fingerprint: string;
  request_key_id: string;
  request_fingerprint: string;
  record_id: string;
  record_version: number;
  record_digest: string;
  share_id: string;
  share_expires_at: number;
  uses: number;
  sweep_interval_secs: number;
  review_expires_at: number;
}

interface EnrollmentRequest {
  name: string;
  recipient_fingerprint: string;
  request_fingerprint: string;
  created_at: number;
  review_digest: string;
  current: Pick<EnrollmentRequest, "recipient_fingerprint" | "request_fingerprint"> | null;
}

type AgentState = "Pending" | "Enrolled" | "Key mismatch" | "All";

interface AgentInfo {
  request_fingerprint: string;
  name: string;
  recipient_key_id: string;
  recipient_fingerprint: string;
}

function keyDetails(keys?: Pick<EnrollmentRequest, "recipient_fingerprint" | "request_fingerprint">): ReactElement | null {
  if (!keys) return null;
  return <dl className="grid min-w-0 gap-2 rounded-lg border bg-muted/40 p-3 text-xs">
    <dt>Recipient fingerprint</dt><dd className="break-all font-mono">{keys.recipient_fingerprint}</dd>
    <dt>Request fingerprint</dt><dd className="break-all font-mono">{keys.request_fingerprint}</dd>
  </dl>;
}

interface SecretInfo {
  name: string;
  versions: number;
  latest_version: number;
  created_at?: number;
  source?: string;
}

interface OutcomeState {
  ok: boolean;
  head: string;
  body: string;
}

const IMPORT_SOURCES = ["Upload file", "Paste .env", "File path", "Bitwarden"] as const;

interface ImportPreview {
  source: string;
  names: string[];
  text: string;
}

const VIEW_META: Record<View, { title: string; desc: string }> = {
  overview: { title: "Overview", desc: "Status, the password cache and the last decision." },
  requests: {
    title: "Requests",
    desc: "Pin the exact version and check the keys before you approve or deny a share.",
  },
  agents: { title: "Agents", desc: "Compare both fingerprints before approving an agent." },
  secrets: { title: "Secrets", desc: "Manage names and versions. Only Keyspout can reveal values." },
  import: { title: "Import", desc: "Import from a .env file, pasted text or Bitwarden." },
  recovery: { title: "Recovery", desc: "Back up your vault or prepare a separate copy for recovery." },
  maintenance: { title: "Maintenance", desc: "Check sweep history and remove expired items." },
};

const NAV: { id: View; label: string; icon: ReactElement }[] = [
  { id: "overview", label: "Overview", icon: <LayoutDashboard className="size-4" /> },
  { id: "requests", label: "Requests", icon: <Inbox className="size-4" /> },
  { id: "agents", label: "Agents", icon: <UsersRound className="size-4" /> },
  { id: "secrets", label: "Secrets", icon: <KeyRound className="size-4" /> },
  { id: "import", label: "Import", icon: <Download className="size-4" /> },
  { id: "recovery", label: "Recovery", icon: <Archive className="size-4" /> },
  { id: "maintenance", label: "Maintenance", icon: <RefreshCw className="size-4" /> },
];

function sessionFrom(raw: Record<string, unknown>): SessionInfo {
  const cacheRaw = raw["cache"];
  const cache =
    cacheRaw !== null && typeof cacheRaw === "object" && !Array.isArray(cacheRaw)
      ? (cacheRaw as Record<string, unknown>)
      : {};
  const numberOrNull = (value: unknown): number | null =>
    typeof value === "number" ? value : null;
  const numberOr = (value: unknown, fallback: number): number =>
    typeof value === "number" ? value : fallback;
  const decisionRaw = raw["last_decision"];
  const last_decision =
    decisionRaw !== null && typeof decisionRaw === "object" && !Array.isArray(decisionRaw)
      ? (decisionRaw as LastDecision)
      : null;
  return {
    role: typeof raw["role"] === "string" ? raw["role"] : "protected-keyspout",
    locked: Boolean(raw["locked"]),
    cache: {
      supported: Boolean(cache["supported"]),
      enabled: Boolean(cache["enabled"]),
      minutes: numberOr(cache["minutes"], 15),
      expires_at: numberOrNull(cache["expires_at"]),
      remaining_secs: numberOrNull(cache["remaining_secs"]),
      default_minutes: numberOr(cache["default_minutes"], 15),
      max_minutes: numberOr(cache["max_minutes"], 1440),
    },
    last_decision,
  };
}

/** A picker fills an editable path. Only the separate recovery action writes data. */
function RecoveryPath({ id, label, value, change, suffix }: {
  id: string; label: string; value: string; change: (path: string) => void; suffix?: string;
}) {
  const [picking, setPicking] = useState(false);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const [error, setError] = useState("");
  const kind = id === "restore-archive" ? "archive" : id === "backup-out" ? "backup" : "folder";
  const action = kind === "archive" ? "Choose file" : kind === "backup" ? "Save as…" : suffix ? "Choose parent" : "Choose folder";

  async function pick() {
    setPicking(true);
    setError("");
    try {
      const answer = await invoke(["pick-recovery", kind]);
      // A late picker reply must not refill a form after navigation or lock.
      if (!mounted.current) return;
      if (!answer.ok) { setError(answer.stderr); return; }
      const path = answer.document?.path;
      if (typeof path === "string") change(suffix ? path.replace(/\/$/, "") + "/" + suffix : path);
    } catch {
      setError("Could not open the picker. Enter the path manually.");
    } finally {
      setPicking(false);
    }
  }

  return <div className="grid gap-1.5">
    <label htmlFor={id} className="text-sm">{label}</label>
    <div className="flex flex-wrap gap-2">
      <Input id={id} data-testid={id} className="min-w-0 flex-1 basis-48" autoComplete="off"
        placeholder="Enter a full path" value={value}
        disabled={picking} onChange={event => { setError(""); change(event.target.value); }} />
      <Button variant="outline" disabled={picking} aria-label={action + " for " + label}
        onClick={() => void pick()}><FolderOpen /> {picking ? "Choosing…" : action}</Button>
    </div>
    {error && <p role="alert" className="text-xs text-amber-300">{error}</p>}
  </div>;
}

/** Both review steps show the same signed fields, including the exact pinned version. */
function ReviewSummary({ doc }: { doc: ReviewDoc }) {
  return <div className="grid min-w-0 gap-3 text-sm">
    <dl className="grid grid-cols-2 gap-3 rounded-lg border bg-background/40 p-3">
      <div><dt className="text-xs text-muted-foreground">Secret</dt>
        <dd data-testid="dialog-protected-review-secret" className="font-mono font-semibold">{doc.secret_name}</dd></div>
      <div><dt className="text-xs text-muted-foreground">Agent</dt>
        <dd data-testid="dialog-protected-review-agent" className="font-mono font-semibold">{doc.agent}</dd></div>
      <div><dt className="text-xs text-muted-foreground">Share expiry</dt><dd>{fmtTime(doc.share_expires_at)}</dd></div>
      <div><dt className="text-xs text-muted-foreground">Uses</dt><dd>{doc.uses}</dd></div>
    </dl>
    <p>Version {doc.record_version} pinned · Decide by {fmtTime(doc.review_expires_at)}</p>
    <details className="rounded-lg border p-3 text-xs">
      <summary className="cursor-pointer text-sm">Request ID, fingerprints and digests</summary>
      <dl data-testid="dialog-protected-review-record" className="mt-3 grid gap-2">
        {[
          ["Request ID", doc.request_id], ["Record ID", doc.record_id],
          ["Record version", doc.record_version], ["sealed digest", doc.record_digest],
          ["request digest", doc.request_digest], ["Review ID", doc.review_id],
          ["Review digest", doc.review_digest],
          ["Recipient key", doc.recipient_key_id + " · " + doc.recipient_fingerprint],
          ["Request key", doc.request_key_id + " · " + doc.request_fingerprint],
        ].map(([label, value]) => <div key={label}>
          <dt className="text-muted-foreground">{label}</dt><dd className="break-all font-mono">{value}</dd>
        </div>)}
      </dl>
    </details>
  </div>;
}

function OutcomeBox({ id, outcome }: { id: string; outcome: OutcomeState | null }): ReactElement {
  return (
    <div
      id={id}
      data-testid={id}
      className={outcome ? `outcome ${outcome.ok ? "ok" : "bad"}` : "outcome"}
      role={outcome?.ok === false ? "alert" : "status"}
      aria-live="polite"
    >
      {outcome && (
        <>
          <div className="oc-head">{outcome.head}</div>
          {outcome.ok ? <details><summary>Technical details</summary><pre>{outcome.body}</pre></details> : <p>{outcome.body}</p>}
        </>
      )}
    </div>
  );
}

function commandNeedsPassword(args: string[]): boolean {
  const first = args[0];
  if (first === "share") {
    return ["review", "approve", "deny"].includes(args[1] ?? "");
  }
  if (first === "secret") {
    return ["set", "get", "rm", "list"].includes(args[1] ?? "");
  }
  if (first === "import") {
    return !args.includes("--preview");
  }
  if (first === "setup") return args.includes("--reset");
  return first === "backup" || first === "restore" || first === "migrate";
}

function countdown(seconds: number): string {
  const safe = Math.max(0, seconds);
  const minutes = Math.floor(safe / 60);
  const rest = safe % 60;
  return `${minutes}:${String(rest).padStart(2, "0")}`;
}

export function ProtectedKeyspoutApp(): ReactElement {
  const [view, setView] = useState<View>("overview");
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [sessionError, setSessionError] = useState("");
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [outcomes, setOutcomes] = useState<Record<string, OutcomeState>>({});
  const [busy, setBusy] = useState<Record<string, boolean>>({});
  // Cache-off verification opens navigation only. Each vault command still needs its own password.
  const [verifiedOnce, setVerifiedOnce] = useState(false);
  const [unlockPw, setUnlockPw] = useState("");
  const [actionPassword, setActionPassword] = useState("");
  const [statusDoc, setStatusDoc] = useState<Record<string, unknown> | null>(null);
  const [pending, setPending] = useState<PendingRequest[]>([]);
  const [reviewId, setReviewId] = useState("");
  const [reviewDoc, setReviewDoc] = useState<ReviewDoc | null>(null);
  const [confirmKind, setConfirmKind] = useState<"approve" | "deny" | null>(null);
  const [dialogError, setDialogError] = useState("");
  const [agents, setAgents] = useState<AgentInfo[]>([]);
  const [secretQuery, setSecretQuery] = useState("");
  const [secrets, setSecrets] = useState<SecretInfo[]>([]);
  const [readingSecret, setReadingSecret] = useState("");
  const [revealed, setRevealed] = useState<{ name: string; value: string } | null>(null);
  const [secretName, setSecretName] = useState("");
  const [secretValue, setSecretValue] = useState("");
  const [confirmation, setConfirmation] = useState<"approveAgent" | "removeAgent" | "removeSecret" | null>(null);
  const [agentName, setAgentName] = useState("");
  const [incoming, setIncoming] = useState<EnrollmentRequest[]>([]);
  const [agentFilter, setAgentFilter] = useState<AgentState>("Pending");
  const [agentSearch, setAgentSearch] = useState("");
  const [agentRead, setAgentRead] = useState("Reading enrollments…");
  const [verified, setVerified] = useState(false);
  const [editSecret, setEditSecret] = useState<"new" | "update" | null>(null);
  const [deleteName, setDeleteName] = useState("");
  const [secretStale, setSecretStale] = useState(true);
  const [secretListRead, setSecretListRead] = useState(false);
  const agentGeneration = useRef(0);
  const secretGeneration = useRef(0);
  const [managing, setManaging] = useState(false);
  const approval = incoming.find(row => row.name === agentName);
  const waiting = incoming.filter(row => !row.current);
  const conflicts = incoming.filter(row => row.current);
  const enrolled = agents.filter(row => !conflicts.some(other => other.name === row.name));
  const groups = { Pending: waiting, Enrolled: enrolled, "Key mismatch": conflicts, All: [...incoming, ...enrolled] };
  const visibleAgents = groups[agentFilter].filter(row => row.name.toLowerCase().includes(agentSearch.trim().toLowerCase()));
  const visibleSecrets = secrets.filter(row => row.name.toLowerCase().includes(secretQuery.trim().toLowerCase()));
  const [importPath, setImportPath] = useState("");
  const [source, setSource] = useState<string>(IMPORT_SOURCES[0]);
  const importing = Object.keys(busy).some(key => key.startsWith("import") && busy[key]);
  const [importPreview, setImportPreview] = useState<ImportPreview | null>(null);
  const [backupOut, setBackupOut] = useState("");
  const [restoreArchive, setRestoreArchive] = useState("");
  const [restoreInto, setRestoreInto] = useState("");
  const [migrateFrom, setMigrateFrom] = useState("");
  const [migrateInto, setMigrateInto] = useState("");
  const [recoveryConfirm, setRecoveryConfirm] = useState<"restore" | "migrate" | null>(null);
  const [recoveryError, setRecoveryError] = useState("");
  const [recoveryStaged, setRecoveryStaged] = useState<{
    kind: "restore" | "migrate";
    path: string;
    vault_id: string | undefined;
    next: string | undefined;
  } | null>(null);
  const [resetOpen, setResetOpen] = useState(false);
  const [removedCount, setRemovedCount] = useState<number | null>(null);
  const [resetPhrase, setResetPhrase] = useState("");
  const [resetError, setResetError] = useState("");
  const [resetResult, setResetResult] = useState<{ backup: string; vault_id: string | undefined } | null>(null);
  const [cacheMinutes, setCacheMinutes] = useState("15");
  const [cacheMessage, setCacheMessage] = useState("");
  const cacheInitialised = useRef(false);
  const expiryRef = useRef<number | null>(null);

  const setBusyKey = (key: string, value: boolean): void => {
    setBusy((prev) => ({ ...prev, [key]: value }));
  };

  const showOutcome = (key: string, ans: Answer, okHead?: string): void => {
    const receipts: Record<string,string> = {
      "secrets-out": "Secret list updated", "agents-out": "Enrollment list updated",
      "import-out": "Import result", "sweep-out": "Sweep complete", "status-out": "Status updated"
    };
    const head = ans.ok ? (okHead ?? receipts[key] ?? "Done") : `Refused (exit ${ans.exit})`;
    let body: string;
    if (ans.ok) {
      body = ans.document !== null ? JSON.stringify(ans.document, null, 2) : ans.stdout.trim() || "Done";
    } else {
      body = ans.stderr.trim() || ans.stdout.trim() || "no message";
    }
    setOutcomes((prev) => ({ ...prev, [key]: { ok: ans.ok, head, body } }));
  };

  const showError = (key: string, message: string): void => {
    setOutcomes((prev) => ({ ...prev, [key]: { ok: false, head: "Refused", body: message } }));
  };

  const clearOutcome = (key: string): void => {
    setOutcomes((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  // Lock and expiry both invalidate pending reads before clearing their visible results.
  const clearWorkspace = (): void => {
    setVerifiedOnce(false);
    enteredVault.current = false;
    setView("overview");
    setAgentName("");
    setAgents([]);
    setIncoming([]);
    setAgentSearch("");
    setAgentFilter("Pending");
    setStatusDoc(null);
    setDecisionReceipt("");
    setLastRead("");
    setSecretName("");
    setSecretQuery("");
    setQuery("");
    setVerified(false);
    setStale(true);
    setSecretStale(true);
    listGeneration.current++;
    secretGeneration.current++;
    agentGeneration.current++;
    setBusyKey("queue", false);
    setUnlockPw("");
    setActionPassword("");
    setOutcomes({});
    setReviewId("");
    setBackupOut("");
    setRestoreArchive("");
    setRestoreInto("");
    setMigrateFrom("");
    setMigrateInto("");
    setRecoveryConfirm(null);
    setPending([]);
    setSecrets([]);
    setShowDetail(false);
    clearReveal();
    importEpoch.current++;
    reviewGeneration.current++;
    setSecretValue("");
    setReviewDoc(null);
    setConfirmKind(null);
    setConfirmation(null);
    setEditSecret(null);
    setImportPreview(null);
  };

  const applySession = (next: SessionInfo, initial = false): void => {
    if (next.locked && session && !session.locked) clearWorkspace();
    setSession(next);
    if (initial || !cacheInitialised.current) {
      cacheInitialised.current = true;
      setCacheMinutes(String(next.cache.minutes));
    }
  };

  async function refreshSession(): Promise<SessionInfo | null> {
    try {
      const raw = await api("/api/session", {});
      const next = sessionFrom(raw);
      applySession(next);
      setSessionError("");
      return next;
    } catch (error) {
      setSessionError(errorMessage(error));
      return null;
    }
  }

  useEffect(() => {
    void refreshSession().then((next) => {
      if (next) applySession(next, true);
    });
    // Initial session read only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!session || session.locked) return;
    const expires = session.cache.expires_at;
    if (expires !== null && nowMs >= expires * 1000 && expiryRef.current !== expires) {
      expiryRef.current = expires;
      applySession({...session, locked: true});
      void refreshSession();
    }
    // refreshSession reads the current session and stable setters.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nowMs, session]);

  useEffect(() => {
    const clear = (): void => {
      clearReveal();
      setActionPassword("");
      setSecretValue("");
      setDialogError("");
    };
    const onKey = (event: KeyboardEvent): void => {
      if (event.key === "Escape") clear();
    };
    window.addEventListener("blur", clear);
    document.addEventListener("visibilitychange", clear);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("blur", clear);
      document.removeEventListener("visibilitychange", clear);
      window.removeEventListener("keydown", onKey);
    };
  }, []);

  useEffect(() => {
    reviewGeneration.current++;
    clearReveal();
    importEpoch.current++;
    setSecretValue("");
    setActionPassword("");
    setImportPreview(null);
    clearOutcome("import-out");
    setReviewDoc(null);
    setShowDetail(false);
    setConfirmation(null);
    setConfirmKind(null);
    setDialogError("");
    setRecoveryError("");
    if (!canEnter) return;
    if (view === "requests" && !landingQueue.current) void loadRequests();
    landingQueue.current = false;
    if (view === "overview" && session && !sessionError && cacheValid) void loadRequests();
    secretGeneration.current++;
    setEditSecret(null);
    setVerified(false);
    setDeleteName("");
    if (view === "agents") void loadAgents();
    if (view !== "agents") {
      setAgentFilter("Pending");
      setAgentSearch("");
    }
    if (view === "secrets") {
      setSecretStale(true);
      setSecretListRead(false);
      setSecretQuery("");
    }
    if (view === "secrets" && cacheValid) void loadSecrets();
    if (view === "maintenance" || view === "recovery") void loadStatus();
    // View transitions load non-secret lists.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  const remaining =
    session?.cache.expires_at != null
      ? Math.max(0, session.cache.expires_at - Math.floor(nowMs / 1000))
      : null;
  const cacheValid =
    session !== null && !session.locked && remaining !== null && remaining > 0;
  const cacheEnabled = session?.cache.enabled === true;
  const canEnter = cacheValid || (verifiedOnce && session?.locked && !cacheEnabled);
  const stateLabel = cacheValid ? "unlocked" : "per action";

  async function invokeProtected(
    key: string,
    args: string[],
    opts: { stdin?: string } = {},
  ): Promise<Answer | null> {
    const needs = commandNeedsPassword(args);
    let password: string | undefined;
    if (needs && !cacheValid) {
      if (!desktop && !actionPassword) {
        document.getElementById("action-password")?.focus();
        showError(key, "Enter the vault password for this action. Caching is off or the cache expired.");
        return null;
      }
      password = desktop ? "native" : actionPassword;
      // Consume the field before starting I/O so another click cannot reuse it.
      setActionPassword("");
    }
    try {
      const options: { stdin?: string; password?: string } = {};
      if (opts.stdin !== undefined) options.stdin = opts.stdin;
      if (password !== undefined) options.password = password;
      const answer = await invoke(args, options);
      if (!answer.ok && needs && cacheValid && answer.stderr.includes("vault is locked")) {
        if (session) applySession({ ...session, locked: true });
      }
      return answer;
    } catch (error) {
      showError(key, errorMessage(error));
      return null;
    }
  }

  async function loadStatus(): Promise<void> {
    const ans = await invokeProtected("status-out", ["status"]);
    if (!ans) return;
    if (ans.ok && ans.document) setStatusDoc(ans.document);
    showOutcome("status-out", ans);
  }

  useEffect(() => {
    if (session && canEnter && !sessionError) {
      // Keep navigation interactive while loading the overview. Never queue another vault read here.
      if (view === "overview") void loadStatus();
      if (view !== "agents") void loadAgents();
    }
    // The locked screen needs no CLI reads.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session?.role, canEnter]);

  const [query, setQuery] = useState("");
  const [stale, setStale] = useState(false);
  const [decisionReceipt, setDecisionReceipt] = useState("");
  const [showDetail, setShowDetail] = useState(false);
  const [lastRead, setLastRead] = useState("");
  const enteredVault = useRef(false);
  // A landing redirect already has a fresh queue. A second read blocks Review.
  const landingQueue = useRef(false);
  const listGeneration = useRef(0);
  const matches = (item: PendingRequest) => [item.secret_name, item.agent, item.request_id]
    .some(field => field.toLowerCase().includes(query.trim().toLowerCase()));
  const visible = pending.filter(matches);

  async function loadRequests(landing = false): Promise<void> {
    const generation = ++listGeneration.current;
    setBusyKey("queue", true);
    const ans = await invokeProtected("requests-out", ["share", "requests"]);
    if (generation !== listGeneration.current) return;
    setBusyKey("queue", false);
    setStale(!ans?.ok || !Array.isArray(ans.document?.["pending"]));
    if (!ans?.ok || !Array.isArray(ans.document?.["pending"])) {
      setShowDetail(false);
      setConfirmKind(null);
      setReviewDoc(null);
      if (ans) showOutcome("requests-out", ans);
      return;
    }
    const rows = asArray<PendingRequest>(ans.document?.["pending"]);
    if (reviewDoc && !rows.some(item => item.request_id === reviewDoc.request_id && item.request_digest === reviewDoc.request_digest)) {
      setReviewDoc(null);
      setConfirmKind(null);
      setShowDetail(false);
    }
    setPending(rows);
    setLastRead(new Date().toLocaleTimeString());
    clearOutcome("requests-out");
    if (landing && rows.length) {
      landingQueue.current = true;
      setView("requests");
    }
  }

  // Never reuse a previous approval after either half of the read fails.
  async function loadAgents(): Promise<void> {
    const generation = ++agentGeneration.current;
    setAgentName("");
    setAgentRead("Reading enrollments…");
    setVerified(false);
    setConfirmation(null);
    const [listed, requests] = await Promise.all([
      invokeProtected("agents-out", ["agent", "list"]),
      invokeProtected("agents-out", ["agent", "pending"]),
    ]);
    if (generation !== agentGeneration.current) return;
    if (!listed?.ok || !requests?.ok || !Array.isArray(listed.document?.agents) ||
        !Array.isArray(requests.document?.pending)) {
      setAgents([]);
      setIncoming([]);
      setAgentRead("Enrollment list unavailable. Refresh before deciding.");
      const failed = !listed?.ok ? listed : requests;
      if (failed) showOutcome("agents-out", failed);
      return;
    }
    const next = asArray<EnrollmentRequest>(requests.document.pending);
    setAgents(asArray<AgentInfo>(listed.document.agents));
    setIncoming(next);
    setAgentRead("");
    clearOutcome("agents-out");
  }

  useEffect(() => {
    if (!desktop) return;
    const disconnect = () => {
      clearWorkspace();
      setSession(null);
      setSessionError("Vault disconnected. Check your last operation before reopening.");
    };
    window.addEventListener("keyspout-disconnected",disconnect);
    return () => window.removeEventListener("keyspout-disconnected",disconnect);
  }, []);

  async function doUnlock(): Promise<void> {
    const navigation = listGeneration.current;
    setBusyKey("unlock", true);
    try {
      const raw = await api("/api/unlock", { password: unlockPw });
      const next = sessionFrom(raw);
      setUnlockPw("");
      setActionPassword("");
      applySession(next);
      setVerifiedOnce(raw.verified === true && !next.cache.enabled && next.locked);
      if (!next.locked && view === "overview" && !enteredVault.current && navigation === listGeneration.current) {
        enteredVault.current = true;
        void loadRequests(true);
      }
      clearOutcome("unlock-out");
      setCacheMessage(
        next.cache.enabled
          ? `Unlocked. The cached password expires in ${countdown(next.cache.remaining_secs ?? next.cache.minutes * 60)}.`
          : "Password verified. Caching is off, so every vault action asks for the password again.",
      );
    } catch (error) {
      setUnlockPw("");
      const message =
        error instanceof ApiError && typeof error.doc["stderr"] === "string"
          ? String(error.doc["stderr"])
          : errorMessage(error);
      showError("unlock-out", message);
    } finally {
      setBusyKey("unlock", false);
    }
  }

  async function doLock(): Promise<void> {
    setBusyKey("lock", true);
    try {
      const raw = await api("/api/lock", {});
      // Lock replies omit cache settings. Preserve the preference and drop the old deadline.
      if (session && raw.locked === true) {
        if (verifiedOnce) clearWorkspace();
        applySession({...session, locked: true, cache: {...session.cache, expires_at: null, remaining_secs: null}});
      }
      setCacheMessage("");
    } catch (error) {
      setCacheMessage(errorMessage(error));
    } finally {
      setBusyKey("lock", false);
    }
  }

  async function saveCache(): Promise<void> {
    const trimmed = cacheMinutes.trim();
    if (!/^[0-9]+$/.test(trimmed)) {
      setCacheMessage("Use a whole number of minutes from 0 to 1440 (0 disables caching).");
      return;
    }
    const minutes = Number(trimmed);
    if (minutes > (session?.cache.max_minutes ?? 1440)) {
      setCacheMessage("Use a whole number of minutes from 0 to 1440 (0 disables caching).");
      return;
    }
    setBusyKey("cache", true);
    try {
      const raw = await api("/api/cache", { minutes });
      const next = sessionFrom(raw);
      applySession(next);
      if (next.cache.enabled) setVerifiedOnce(false);
      setCacheMinutes(String(next.cache.minutes));
      setCacheMessage(
        "Saved. The new lifetime applies to the next unlock; the current expiry is unchanged.",
      );
    } catch (error) {
      setCacheMessage(errorMessage(error));
    } finally {
      setBusyKey("cache", false);
    }
  }

  const reviewGeneration = useRef(0);
  useEffect(() => {
    if (reviewDoc && nowMs >= Math.min(reviewDoc.review_expires_at, reviewDoc.share_expires_at) * 1000) {
      setShowDetail(false);
      setReviewDoc(null);
      setConfirmKind(null);
      showError("requests-out", "Review expired. Pin the record again.");
    }
  }, [nowMs, reviewDoc]);

  async function doReview(id: string): Promise<void> {
    if (busy.review || busy.decision || busy.queue || stale) return;
    requestAnimationFrame(() => document.getElementById("review-loading")?.scrollIntoView({ block: "nearest" }));
    setShowDetail(true);
    setDecisionReceipt("");
    setReviewId(id);
    clearOutcome("requests-out");
    const generation = ++reviewGeneration.current;
    setReviewDoc(null);
    setBusyKey("review", true);
    try {
      const ans = await invokeProtected("requests-out", ["share", "review", id]);
      if (generation !== reviewGeneration.current) return;
      if (!ans) { setShowDetail(false); return; }
      if (ans.ok && ans.document) {
        const doc = ans.document as unknown as ReviewDoc;
        if (doc.request_id !== id) {
          setShowDetail(false);
          showError("requests-out", "Request changed. Review again.");
          return;
        }
        setReviewDoc(doc);
        requestAnimationFrame(() => document.querySelector<HTMLElement>('[data-testid="review-detail-card"]')?.focus({preventScroll:true}));
        setReviewId(doc.request_id);
        setShowDetail(true);
        setConfirmKind(null);
        setDialogError("");
        clearOutcome("requests-out");
      } else {
        setShowDetail(false);
        setReviewDoc(null);
        showOutcome("requests-out", ans);
      }
    } finally {
      setBusyKey("review", false);
    }
  }

  function openConfirm(kind: "approve" | "deny"): void {
    if (!reviewDoc || stale || busy["queue"]) {
      showError("requests-out", "Review and pin the exact Record before approving or denying.");
      return;
    }
    setDialogError("");
    setConfirmKind(kind);
  }

  async function submitDecision(): Promise<void> {
    if (stale || busy["queue"] || !confirmKind || !reviewDoc || busy["decision"]) return;
    if (reviewDoc.request_id !== reviewId || Date.now() >= Math.min(reviewDoc.review_expires_at, reviewDoc.share_expires_at) * 1000) {
      setDialogError("The record changed or expired. Cancel and review it again.");
      return;
    }
    setBusyKey("decision", true);
    setDialogError("");
    try {
      const ans = await invokeProtected("requests-out", [
        "share",
        confirmKind,
        reviewDoc.request_id,
      ]);
      if (!ans) {
        setDialogError("Enter the vault password for this decision.");
        return;
      }
      showOutcome("requests-out", ans);
      if (ans.ok) {
        setDecisionReceipt((confirmKind === "approve" ? "Approved. The Operator can fetch the token for " : "Denied. No token issued for ") + reviewDoc.secret_name + " · " + reviewDoc.request_id);
        setShowDetail(false);
        setReviewId("");
        setConfirmKind(null);
        setReviewDoc(null);
        await loadRequests();
        await refreshSession();
      } else {
        setDialogError(ans.stderr.trim() || "The decision was refused.");
      }
    } finally {
      setBusyKey("decision", false);
    }
  }

  async function approveAgent(): Promise<void> {
    const name = agentName.trim();
    if (!name || !approval || approval.current || !verified || agentRead) {
      showError("agents-out", "Refresh enrollments and verify the pending keys.");
      return;
    }
    const ans = await invokeProtected("agents-out", ["agent", "approve", name, "--reviewed", approval.review_digest]);
    if (!ans) return;
    showOutcome("agents-out", ans);
    setVerified(false);
    if (ans.ok) {
      setAgentName("");
      setAgentFilter("Enrolled");
    }
    if (ans.ok || ans.stderr.includes("changed after review")) await loadAgents();
    if (!ans.ok) showOutcome("agents-out", ans);
  }

  async function removeAgent(): Promise<void> {
    const name = agentName.trim();
    if (!name) {
      showError("agents-out", "Enter the agent name to remove.");
      return;
    }
    const ans = await invokeProtected("agents-out", ["agent", "rm", name]);
    if (!ans) return;
    showOutcome("agents-out", ans);
    if (ans.ok) {
      setAgentName("");
      setAgentFilter("Pending");
      await loadAgents();
    }
  }

  async function loadSecrets(): Promise<void> {
    const generation = ++secretGeneration.current;
    setSecretStale(true);
    clearReveal();
    const ans = await invokeProtected("secrets-out", ["secret", "list"]);
    if (generation !== secretGeneration.current || !ans) return;
    setSecretListRead(true);
    if (ans.ok && Array.isArray(ans.document?.secrets)) {
      setSecrets(asArray<SecretInfo>(ans.document.secrets));
      setSecretStale(false);
    }
    showOutcome("secrets-out", ans);
  }

  const revealEpoch = useRef(0);
  // A read can finish after blur, dismissal or lock. Discard its result as well as the visible value.
  function clearReveal(): void {
    revealEpoch.current++;
    setReadingSecret("");
    setRevealed(null);
  }
  useEffect(() => {
    if (!revealed) return;
    const timeout = window.setTimeout(clearReveal, 15000);
    return () => window.clearTimeout(timeout);
  }, [revealed]);

  async function revealSecret(name: string): Promise<void> {
    const epoch = ++revealEpoch.current;
    setSecretName(name);
    setRevealed(null);
    clearOutcome("secrets-out");
    setReadingSecret(name);
    requestAnimationFrame(() => document.getElementById("reveal-progress")?.scrollIntoView({block:"nearest"}));
    const ans = await invokeProtected("secrets-out", ["secret", "get", name]);
    if (epoch !== revealEpoch.current) return;
    setReadingSecret("");
    if (!ans) return;
    if (!ans.ok) {
      showOutcome("secrets-out", ans);
      return;
    }
    if (desktop && ans.document?.["shown"] === true) return;
    const value =
      typeof ans.document?.["value"] === "string" ? ans.document["value"] : ans.stdout;
    if (!value) {
      showError("secrets-out", "This version is empty. Update the secret before sharing it.");
      return;
    }
    setRevealed({ name, value });
    requestAnimationFrame(() => document.getElementById("secret-reveal")?.scrollIntoView({block:"nearest"}));
  }

  async function storeSecret(): Promise<void> {
    const name = secretName.trim();
    if (!name) {
      showError("secrets-out", "Enter a secret name to store.");
      return;
    }
    setRevealed(null);
    const ans = await invokeProtected("secrets-out", ["secret", "set", name], {
      stdin: secretValue,
    });
    setSecretValue("");
    if (!ans) return;
    if (ans.ok) {
      setSecretQuery("");
      setEditSecret(null);
      if (cacheValid) await loadSecrets();
      else setSecretStale(true);
    }
    showOutcome("secrets-out", ans);
  }

  async function removeSecret(): Promise<void> {
    const name = secretName.trim();
    if (!name) {
      showError("secrets-out", "Enter a secret name to remove.");
      return;
    }
    clearReveal();
    const ans = await invokeProtected("secrets-out", ["secret", "rm", name]);
    if (!ans) return;
    if (ans.ok) {
      if (cacheValid) await loadSecrets();
      else setSecretStale(true);
    }
    showOutcome("secrets-out", ans);
  }

  function editVersion(name?: string): void {
    clearReveal();
    setSecretValue("");
    setSecretName(name ?? "");
    setEditSecret(name ? "update" : "new");
    clearOutcome("secrets-out");
  }

  async function commitManagement(): Promise<void> {
    if (!confirmation || managing) return;
    setManaging(true);
    try {
      await ({approveAgent, removeAgent, removeSecret})[confirmation]();
    } finally {
      setManaging(false);
      setConfirmation(null);
      setDeleteName("");
    }
  }

  const importEpoch = useRef(0);
  async function importPathRun(previewOnly: boolean): Promise<void> {
    const path = importPath.trim();
    if (!path) {
      showError("import-out", "Enter a .env file path.");
      return;
    }
    if (!previewOnly && (!importPreview?.names.length || importPreview.source !== path || importPreview.text)) return;
    const epoch = ++importEpoch.current;
    setImportPreview(null);
    clearOutcome("import-out");
    setBusyKey("import", true);
    try {
      const args = previewOnly
        ? ["import", "--preview", path]
        : ["import", "--reviewed", path];
      const ans = await invokeProtected("import-out", args, previewOnly ? {} : { stdin: JSON.stringify(importPreview?.names) });
      if (!ans || epoch !== importEpoch.current) return;
      if (previewOnly && ans.ok) {
        const names = asArray<string>(ans.document?.["names"]);
        setImportPreview({ source: path, names, text: "" });
      }
      if (!previewOnly || !ans.ok) showOutcome("import-out", ans);
    } finally {
      setBusyKey("import", false);
    }
  }

  function clearImport() {
    importEpoch.current++;
    setImportPreview(null);
    clearOutcome("import-out");
  }

  // Keep the exact reviewed input in memory until commit, dismissal or lock.
  async function previewImportFile(file: File | string): Promise<void> {
    const epoch = ++importEpoch.current;
    setImportPreview(null);
    clearOutcome("import-out");
    setBusyKey("import-preview", true);
    try {
      const text = typeof file === "string" ? file : await file.text();
      if (epoch !== importEpoch.current) return;
      if (!text.trim()) { showError("import-out", "Provide at least one NAME=value line."); return; }
      const ans = await invokeProtected("import-out", ["import", "--preview", "--stdin"], {
        stdin: text,
      });
      if (!ans || epoch !== importEpoch.current) return;
      if (ans.ok) {
        const names = asArray<string>(ans.document?.["names"]);
        setImportPreview({ source: desktop ? (text === "choose" ? "selected file" : "clipboard") : typeof file === "string" ? "pasted text" : file.name, names, text });
      }
      if (!ans.ok) showOutcome("import-out", ans);
    } catch {
      if (epoch === importEpoch.current) showError("import-out", "Could not read the file. Choose it again or paste its contents.");
    } finally {
      setBusyKey("import-preview", false);
    }
  }

  async function commitImportPreview(): Promise<void> {
    if (!importPreview || importPreview.text === "") {
      showError("import-out", "Preview a file or path with bytes before importing.");
      return;
    }
    const epoch = ++importEpoch.current;
    setBusyKey("import-commit", true);
    try {
      const ans = await invokeProtected("import-out", ["import", "--stdin"], {
        stdin: importPreview.text,
      });
      if (epoch !== importEpoch.current) return;
      setImportPreview(null);
      if (ans) showOutcome("import-out", ans);
    } finally {
      setBusyKey("import-commit", false);
    }
  }

  async function importBitwarden(): Promise<Answer | null> {
    const epoch = ++importEpoch.current;
    setBusyKey("import-bw", true);
    try {
      const ans = await invokeProtected("import-out", ["import", "--from", "bitwarden"]);
      if (!ans || epoch !== importEpoch.current) return null;
      showOutcome("import-out", ans);
      return ans;
    } finally {
      setBusyKey("import-bw", false);
    }
  }

  async function doBackup(): Promise<void> {
    const path = backupOut.trim();
    if (!path) {
      showError("backup-result", "Enter a backup output path.");
      return;
    }
    clearOutcome("backup-result");
    setBusyKey("backup", true);
    const ans = await invokeProtected("backup-result", ["backup", path]);
    setBusyKey("backup", false);
    if (ans?.ok) setRestoreArchive(current => current || path);
    if (!ans) return;
    showOutcome("backup-result", ans, ans.ok ? "Verified backup written" : undefined);
  }

  function openRecoveryConfirm(kind: "restore" | "migrate"): void {
    if (kind === "restore" && (!restoreArchive.trim() || !restoreInto.trim())) {
      showError("recovery-out", "Enter both a backup archive and a fresh restore directory.");
      return;
    }
    if (kind === "migrate" && (!migrateFrom.trim() || !migrateInto.trim())) {
      showError("recovery-out", "Enter both a Personal source and a fresh Protected directory.");
      return;
    }
    setRecoveryError("");
    setRecoveryConfirm(kind);
  }

  async function confirmRestore(): Promise<void> {
    const archive = restoreArchive.trim();
    const into = restoreInto.trim();
    if (!archive || !into) return;
    setBusyKey("recovery", true);
    setRecoveryError("");
    try {
      const ans = await invokeProtected("recovery-out", ["restore", archive, "--into", into]);
      if (!ans) {
        setRecoveryError((desktop || actionPassword) ? "The restore was refused." : "Enter the vault password for this restore.");
        return;
      }
      if (!ans.ok) {
        setRecoveryError(ans.stderr.trim() || "The restore was refused.");
        showOutcome("recovery-out", ans);
        return;
      }
      const info = (ans.document ?? {}) as Record<string, unknown>;
      setRecoveryStaged({
        kind: "restore",
        path: into,
        vault_id: typeof info["vault_id"] === "string" ? info["vault_id"] : undefined,
        next: typeof info["next"] === "string" ? info["next"] : undefined,
      });
      showOutcome("recovery-out", ans, "Staged restore verified; cutover is incomplete.");
      setRecoveryConfirm(null);
      await refreshSession();
    } finally {
      setBusyKey("recovery", false);
    }
  }

  async function confirmMigrate(): Promise<void> {
    const from = migrateFrom.trim();
    const into = migrateInto.trim();
    if (!from || !into) return;
    setBusyKey("recovery", true);
    setRecoveryError("");
    try {
      const ans = await invokeProtected("recovery-out", ["migrate", "--from", from, "--into", into]);
      if (!ans) {
        setRecoveryError((desktop || actionPassword) ? "The migration was refused." : "Enter the vault password for this migration.");
        return;
      }
      if (!ans.ok) {
        setRecoveryError(ans.stderr.trim() || "The migration was refused.");
        showOutcome("recovery-out", ans);
        return;
      }
      const info = (ans.document ?? {}) as Record<string, unknown>;
      setRecoveryStaged({
        kind: "migrate",
        path: into,
        vault_id: typeof info["vault_id"] === "string" ? info["vault_id"] : undefined,
        next: typeof info["next"] === "string" ? info["next"] : undefined,
      });
      showOutcome("recovery-out", ans, "Staged copy verified; cutover is incomplete.");
      setRecoveryConfirm(null);
      await refreshSession();
    } finally {
      setBusyKey("recovery", false);
    }
  }

  async function confirmReset(): Promise<void> {
    if (resetPhrase.trim() !== "reset") return;
    setBusyKey("reset", true);
    setResetError("");
    try {
      const ans = await invokeProtected("recovery-out", ["setup", "--reset", "--confirm", "reset"]);
      if (!ans) {
        setResetError((desktop || actionPassword) ? "The reset was refused." : "Enter the vault password for this reset.");
        return;
      }
      if (!ans.ok) {
        setResetError(ans.stderr.trim() || "The reset was refused.");
        showOutcome("recovery-out", ans);
        return;
      }
      const info = (ans.document ?? {}) as Record<string, unknown>;
      const backup = typeof info["reset_backup"] === "string" ? info["reset_backup"] : "";
      setResetResult({
        backup,
        vault_id: typeof info["vault_id"] === "string" ? info["vault_id"] : undefined,
      });
      setRecoveryStaged(null);
      setResetOpen(false);
      setResetPhrase("");
      showOutcome("recovery-out", ans, "Reset complete. Backup kept and verified.");
      await refreshSession();
    } finally {
      setBusyKey("reset", false);
    }
  }

  async function doSweep(): Promise<void> {
    setBusyKey("sweep", true);
    try {
      const ans = await invokeProtected("sweep-out", ["sweep"]);
      if (!ans) return;
      const removed = ans.document?.["removed"];
      setRemovedCount(ans.ok && Array.isArray(removed) ? removed.length : null);
      showOutcome("sweep-out", ans);
      if (ans.ok) await loadStatus();
      await refreshSession();
    } finally {
      setBusyKey("sweep", false);
    }
  }

  async function doTeam(): Promise<void> {
    setBusyKey("team", true);
    try {
      const ans = await invokeProtected("team-out", ["team", "list"]);
      if (!ans) return;
      showOutcome("team-out", ans);
    } finally {
      setBusyKey("team", false);
    }
  }

  function selectEnrollment(name: string): void {
    // Switching keys invalidates any previous fingerprint confirmation.
    if (name !== agentName) {
      setVerified(false);
      setConfirmation(null);
      setAgentName(name);
    }
    requestAnimationFrame(() => document.getElementById("enrollment-keys")?.focus());
  }

  const meta = VIEW_META[view];
  const lastDecision = session?.last_decision ?? null;

  // Keep the entire workspace, including portals, out of the locked DOM.
  if (busy.lock) return <main className="protected-role grid min-h-dvh place-items-center" role="status">Locking…</main>;
  if (resetResult) {
    return (
      <main className="protected-role grid min-h-dvh place-items-center px-6">
        <Card data-testid="recovery-reset-card" className="border-destructive/70">
          <CardHeader>
            <CardTitle>Reset complete</CardTitle>
            <CardDescription>
              The reset backup was verified before the old store was removed. {desktop ?
                "Quit both windows. Run the administrator configuration step to create a fresh vault, then reopen both apps." :
                "Run ksp setup as the Keyspout account to create a fresh vault."}
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-2 text-sm">
            <div>
              <span className="text-muted-foreground">Backup kept at: </span>
              <span className="break-all font-mono text-xs">{resetResult.backup || "backup path not reported"}</span>
            </div>
            {resetResult.vault_id && (
              <div>
                <span className="text-muted-foreground">New vault id: </span>
                <span className="break-all font-mono text-xs">{resetResult.vault_id}</span>
              </div>
            )}
            <p className="text-xs text-muted-foreground">
              Re-enroll agents and import secrets again; old tokens, agent keys and bindings are not restored.
            </p>
          </CardContent>
        </Card>
      </main>
    );
  }
  if (!canEnter) {
    return (
      <main className="protected-role grid min-h-dvh place-items-center px-6">
        {session && <span hidden data-testid="state-chip">locked</span>}
        {!session ? (
          <div role="status">{sessionError || "Checking session…"}
            {sessionError && <Button variant="outline" onClick={() => void refreshSession()}>Retry</Button>}
          </div>
        ) : (
          <form id="unlock-card" data-testid="unlock-card" className="grid w-full max-w-sm gap-5"
            onSubmit={event => {
              event.preventDefault();
              if (!busy.unlock) void doUnlock();
            }}>
            <Lock className="mx-auto size-11 rounded-xl bg-primary p-2 text-primary-foreground" />
            <h1 className="text-center font-semibold">Unlock Keyspout</h1>
            {desktop ? <p className="text-sm text-muted-foreground">Continue to the macOS password prompt.</p> : <label className="grid gap-2">Vault password
              <Input id="unlock-pw" data-testid="unlock-pw" type="password" autoComplete="current-password"
                autoFocus required value={unlockPw} onChange={event => setUnlockPw(event.target.value)} />
            </label>}
            <Button type="submit" id="unlock-go" data-testid="unlock-go" disabled={busy.unlock}>
              {busy.unlock ? "Unlocking…" : "Unlock"}
            </Button>
            <OutcomeBox id="unlock-out" outcome={outcomes["unlock-out"] ?? null} />
          </form>
        )}
      </main>
    );
  }

  return (
    <div className="protected-role flex h-screen flex-col overflow-hidden bg-background text-foreground">
      <header className="flex min-h-12 shrink-0 flex-wrap items-center justify-between gap-3 border-b px-4 py-2">
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex size-7 items-center justify-center rounded-md bg-primary text-[10px] font-bold text-primary-foreground">
            KS
          </span>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold">Keyspout</div>
            <div className="truncate text-[11px] text-muted-foreground">
              Protected Keyspout app
            </div>
          </div>
          <Badge variant="outline" className="text-primary">
            Protected Keyspout app
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {cacheEnabled && cacheValid && (
            <Badge variant="outline" className="text-primary">
              <Clock className="size-3" /> expires in {countdown(remaining ?? 0)}
            </Badge>
          )}
          {!cacheEnabled && (
            <Badge variant="outline" className="text-amber-500">
              caching off for next unlock
            </Badge>
          )}
          <span
            id="state-chip"
            data-testid="state-chip"
            role="status"
            aria-live="polite"
            className={
              cacheValid
                ? "rounded-md border border-primary/40 px-2 py-1 text-xs text-primary"
                : "rounded-md border border-amber-500/40 px-2 py-1 text-xs text-amber-500"
            }
          >
            {stateLabel}
          </span>
          <Button
            id="lock-btn"
            data-testid="lock-btn"
            variant="ghost"
            size="sm"
            onClick={() => void doLock()}
          >
            <Lock /> Lock
          </Button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1 flex-col md:flex-row">
        <nav
          aria-label="Primary"
          className="flex w-full shrink-0 gap-1 overflow-x-auto border-b bg-sidebar p-2 md:w-56 md:flex-col md:gap-0 md:overflow-y-auto md:border-b-0 md:border-r md:p-0"
        >
          <div className="flex gap-1 md:flex-1 md:flex-col md:py-4">
            {NAV.map((item) => {
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-testid={`protected-nav-${item.id}`}
                  aria-current={active ? "page" : undefined}
                  onClick={() => { listGeneration.current++; setBusyKey("queue",false); setView(item.id); }}
                  className={
                    active
                      ? "relative flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-md bg-accent px-3 py-2 text-left text-sm font-medium text-accent-foreground md:w-full md:rounded-none md:px-4 md:py-2.5"
                      : "relative flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-md px-3 py-2 text-left text-sm text-muted-foreground hover:bg-accent/40 hover:text-foreground md:w-full md:rounded-none md:px-4 md:py-2.5"
                  }
                >
                  {item.icon}
                  {item.label}
                  {item.id === "agents" && !agentRead && waiting.length > 0 && <Badge className="ml-auto" aria-label={waiting.length + " pending enrollments"}>{waiting.length}</Badge>}
                  {item.id === "requests" && !stale && pending.length > 0 && <Badge className="ml-auto">{pending.length}</Badge>}
                </button>
              );
            })}
          </div>
          <div className="hidden border-t p-4 text-[11px] leading-relaxed text-muted-foreground md:block">
            Account-local service
            <br />
            No command runs with a token here
          </div>
        </nav>

        <main className="min-w-0 flex-1 overflow-y-auto">
          <div className="px-4 pt-5 sm:px-6">
            <h1 className="text-2xl font-semibold tracking-tight">{meta.title}</h1>
            <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{meta.desc}</p>
            <div className="mt-2 flex items-center gap-2 border-b pb-4 text-xs text-muted-foreground">
              <span className="font-medium text-primary">
                {cacheValid ? "Cached session" : "Password required per action"}
              </span>
              <span aria-hidden>·</span>
              <span>Protected Keyspout app</span>
            </div>
          </div>

          <div className="grid gap-4 p-4 sm:p-6">
            {!desktop && verifiedOnce && !cacheValid && ["secrets", "import", "maintenance", "recovery", "requests"].includes(view) && (
              <label className="grid gap-2 text-sm">Vault password for this action (caching off)
                <Input id="action-password" data-testid="action-password" type="password"
                  autoComplete="off" value={actionPassword} onChange={event => setActionPassword(event.target.value)} />
              </label>
            )}

            {session && view === "overview" && (
              <>
                <div className="next-action flex flex-wrap items-center justify-between gap-2">
                  <span>{cacheValid ? "Check the agent keys before you issue a share." : "Caching is off. Enter the password for each vault action."}</span>
                  <div className="flex flex-wrap gap-2">
                    <Button variant="outline" onClick={() => setView("agents")}>{agentRead ? "Check agents" : waiting.length + " pending enrollments"}</Button>
                    <Button variant="outline" onClick={() => setView("requests")}>Review queue</Button>
                  </div>
                </div>
                {(typeof statusDoc?.["staged_migration"] === "string" || recoveryStaged) && (
                  <Card data-testid="overview-staged-card" className="border-amber-500/50">
                    <CardHeader>
                      <CardTitle className="text-amber-500">
                        Staged copy verified; cutover is incomplete.
                      </CardTitle>
                      <CardDescription>
                        {recoveryStaged
                          ? `A staged ${recoveryStaged.kind} at ${recoveryStaged.path} awaits explicit setup adoption. Review it under Recovery.`
                          : "This store carries a staged migration marker. Review it under Recovery and complete setup adoption explicitly."}
                      </CardDescription>
                    </CardHeader>
                  </Card>
                )}
                {lastDecision && (
                  <Card data-testid="last-decision-card">
                    <CardHeader>
                      <CardTitle>Last decision</CardTitle>
                      <CardDescription>
                        Shown after a reload or lock so the outcome is not lost.
                      </CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-2 text-sm sm:grid-cols-2">
                      <div>
                        <span className="text-muted-foreground">Request: </span>
                        <span className="font-mono">{lastDecision.request_id}</span>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Outcome: </span>
                        <Badge variant="outline">{lastDecision.outcome ?? lastDecision.action}</Badge>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Agent: </span>
                        {lastDecision.agent ?? "-"}
                      </div>
                      <div>
                        <span className="text-muted-foreground">Existing: </span>
                        {lastDecision.existing ? "yes" : "no"}
                      </div>
                      {lastDecision.share_ref && (
                        <div className="break-all sm:col-span-2">
                          <span className="text-muted-foreground">Share reference: </span>
                          <span className="font-mono">{lastDecision.share_ref}</span>
                        </div>
                      )}
                      {lastDecision.token_file && (
                        <div className="break-all sm:col-span-2">
                          <span className="text-muted-foreground">Token file: </span>
                          <span className="font-mono">{lastDecision.token_file}</span>
                        </div>
                      )}
                    </CardContent>
                  </Card>
                )}

                <Card data-testid="cache-card">
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <Clock className="size-4" /> Password cache
                    </CardTitle>
                    <CardDescription>
                      The password is held only in memory and zeroized on Lock, expiry or service
                      exit. It is never persisted.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-3">
                    <div className="grid gap-2 text-sm sm:grid-cols-2">
                      <div>
                        <span className="text-muted-foreground">Caching: </span>
                        {cacheEnabled ? "enabled" : "off"}
                      </div>
                      <div>
                        <span className="text-muted-foreground">Lifetime: </span>
                        {session.cache.minutes} minute(s)
                      </div>
                      <div>
                        <span className="text-muted-foreground">Expires at: </span>
                        {session.cache.expires_at ? fmtTime(session.cache.expires_at) : "not cached"}
                      </div>
                      <div>
                        <span className="text-muted-foreground">Remaining: </span>
                        {cacheValid ? countdown(remaining ?? 0) : "none"}
                      </div>
                    </div>
                    <Separator />
                    <div className="grid gap-2 sm:max-w-md">
                      <label className="grid gap-1 text-xs text-muted-foreground">
                        Cache lifetime in minutes (0 disables; {session.cache.default_minutes} is
                        the default, {session.cache.max_minutes} the maximum)
                        <Input
                          id="cache-minutes"
                          data-testid="cache-minutes"
                          type="number"
                          min="0"
                          max={session.cache.max_minutes}
                          value={cacheMinutes}
                          onChange={(event) => setCacheMinutes(event.target.value)}
                        />
                      </label>
                      <div className="flex flex-wrap gap-2">
                        <Button
                          id="cache-save"
                          data-testid="cache-save"
                          size="sm"
                          disabled={busy["cache"] === true}
                          onClick={() => void saveCache()}
                        >
                          <Settings /> Save cache setting
                        </Button>
                        {[5, 15, 30, 60].map((preset) => (
                          <Button
                            key={preset}
                            size="sm"
                            variant="outline"
                            onClick={() => setCacheMinutes(String(preset))}
                          >
                            {preset}m
                          </Button>
                        ))}
                        <Button size="sm" variant="outline" onClick={() => setCacheMinutes("0")}>
                          Off
                        </Button>
                      </div>
                    </div>
                    {cacheMessage && (
                      <p data-testid="cache-message" className="text-xs text-muted-foreground">
                        {cacheMessage}
                      </p>
                    )}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle>Status</CardTitle>
                    <CardDescription>
                      Role, vault, agents and sweep proof freshness. A configured job is not proof
                      that a sweep ran.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-3">
                    <div>
                      <Button
                        id="status-go"
                        data-testid="status-go"
                        variant="outline"
                        size="sm"
                        onClick={() => void loadStatus()}
                      >
                        <RefreshCw /> Read status
                      </Button>
                    </div>
                    {statusDoc && (
                      <dl className="grid gap-2 text-sm sm:grid-cols-2">
                        {Object.entries(statusDoc)
                          .filter(([key]) => key !== "ok")
                          .map(([key, value]) => (
                            <div key={key} className="rounded-md border p-2">
                              <dt className="text-xs text-muted-foreground">{key}</dt>
                              <dd className="break-all font-mono text-xs">
                                {typeof value === "string" || typeof value === "number"
                                  ? String(value)
                                  : JSON.stringify(value)}
                              </dd>
                            </div>
                          ))}
                      </dl>
                    )}
                    <OutcomeBox id="status-out" outcome={outcomes["status-out"] ?? null} />
                  </CardContent>
                </Card>
              </>
            )}

            {view === "requests" && (
              <div className={"request-workspace" + (showDetail ? " has-detail" : "")}>
                <Card>
                  <CardHeader>
                    <CardTitle>Review requests</CardTitle>
                    <CardDescription>
                      Select a request to pin the exact record. Approval and denial each require confirmation.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-3">
                    {decisionReceipt && <p role="status" className="next-action">{decisionReceipt}</p>}
                    <Input type="search" aria-label="Search requests" placeholder="Search name, agent or ID" value={query}
                      disabled={busy.review || busy.decision} onChange={event => { setQuery(event.target.value); setReviewDoc(null); setShowDetail(false); setReviewId(""); reviewGeneration.current++; }} />
                    <p role="status">{busy["queue"] ? "Reading requests…" : stale ? "Stale queue. Retry before review." :
                      lastRead ? visible.length + " of " + pending.length + " requests · Updated " + lastRead : "Waiting for queue"}</p>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        id="requests-go"
                        data-testid="requests-go"
                        variant="outline"
                        size="sm"
                        disabled={busy.queue || busy.review || busy.decision}
                        onClick={() => void loadRequests()}
                      >
                        <RefreshCw /> {busy.queue ? "Reading…" : "List requests"}
                      </Button>
                    </div>
                    <div className="overflow-hidden rounded-md border">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Request</TableHead>
                            <TableHead>Secret</TableHead>
                            <TableHead>Agent</TableHead>
                            <TableHead>Expires</TableHead>
                            <TableHead>Uses</TableHead>
                            <TableHead>State</TableHead>
                            <TableHead>Action</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {visible.map((item) => (
                            <TableRow key={item.request_id} title={item.request_id} aria-selected={showDetail && reviewId === item.request_id}
                              onClick={() => void doReview(item.request_id)} data-testid={`queue-row-${item.request_id}`}>
                              <TableCell className="font-mono text-xs" title={item.request_id}>{item.request_id.slice(-8)}</TableCell>
                              <TableCell className="font-mono">{item.secret_name}</TableCell>
                              <TableCell>{item.agent}</TableCell>
                              <TableCell>{fmtTime(item.expires_at)}</TableCell>
                              <TableCell>{item.uses}</TableCell>
                              <TableCell>
                                <span className="block font-mono text-xs text-muted-foreground" title={item.request_id}>{item.request_id.slice(-8)}</span>
                                <Badge
                                  variant="outline"
                                  className={item.review_pending ? "text-primary" : "text-amber-500"}
                                >
                                  {item.review_pending ? "reviewed" : "pending"}
                                </Badge>
                              </TableCell>
                              <TableCell>
                                <Button
                                  data-testid={`queue-review-${item.request_id}`}
                                  size="sm"
                                  variant="default"
                                  disabled={stale || busy.queue || busy.review || busy.decision}
                                  onClick={event => {event.stopPropagation(); void doReview(item.request_id);}}
                                >
                                  {busy.review && reviewId === item.request_id ? "Checking…" : "Review"}
                                </Button>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                    {query && !visible.length && <Button variant="outline" onClick={() => setQuery("")}>Clear search</Button>}
                    {!stale && lastRead && pending.length === 0 && (
                      <p className="text-sm text-muted-foreground">
                        No pending requests. Use List requests to refresh.
                      </p>
                    )}
                    <OutcomeBox id="requests-out" outcome={outcomes["requests-out"] ?? null} />
                  </CardContent>
                </Card>

                <Card data-testid="review-detail-card" tabIndex={-1}>
                  <Button className="mx-4 min-[1120px]:hidden" variant="ghost" onClick={() => {
                    setShowDetail(false);
                    requestAnimationFrame(() => document.getElementById("requests-go")?.focus());
                  }}>← All requests</Button>
                  <CardHeader>
                    <CardTitle data-testid="review-detail-title">
                      {reviewDoc
                        ? "Review request"
                        : busy.review ? "Checking request…" : "Select a request"}
                    </CardTitle>
                    <CardDescription data-testid="dialog-protected-review-description">
                      {reviewDoc
                        ? "Check the agent and access limits. You can confirm or cancel in the next step."
                        : busy.review ? <span id="review-loading" role="status">Verifying the signed request and pinning the Record…</span>
                        : "Click Review on a row to pin its Record."}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-3">
                    {reviewDoc ? (
                      <ReviewSummary doc={reviewDoc} />
                    ) : (
                      <p className="text-sm text-muted-foreground">
                        No exact Record is pinned yet. Approve and Deny stay disabled until a review
                        succeeds.
                      </p>
                    )}
                    <div className="flex flex-wrap gap-2">
                      <Button
                        id="approve-go"
                        data-testid="review-approve-open"
                        disabled={!reviewDoc || busy["decision"] === true}
                        onClick={() => openConfirm("approve")}
                      >
                        Approve and issue token
                      </Button>
                      <Button
                        id="deny-go"
                        data-testid="review-deny-open"
                        variant="destructive"
                        disabled={!reviewDoc || busy["decision"] === true}
                        onClick={() => openConfirm("deny")}
                      >
                        Deny request
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              </div>
            )}

            {view === "agents" && (
              <div className="enrollment-workspace grid min-w-0 items-start gap-5 xl:grid-cols-2">
                <Card className="min-w-0">
                  <CardHeader>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <CardTitle>Agent enrollments</CardTitle>
                      <Button id="agents-go" data-testid="agents-go" size="sm" variant="outline"
                        onClick={() => void loadAgents()}>
                        <RefreshCw /> Refresh
                      </Button>
                    </div>
                    <CardDescription>Public keys only. The Operator keeps each private key.</CardDescription>
                  </CardHeader>
                  <CardContent className="grid min-w-0 gap-4">
                    <div className="flex flex-wrap gap-2" aria-label="Enrollment state">
                      {(Object.keys(groups) as AgentState[]).map(state => (
                        <Button key={state} variant={agentFilter === state ? "default" : "outline"}
                          size="sm" aria-pressed={agentFilter === state}
                          onClick={() => { setAgentFilter(state); setAgentName(""); setVerified(false); }}>
                          {state} {agentRead ? "…" : groups[state].length}
                        </Button>
                      ))}
                    </div>
                    <Input type="search" aria-label="Search agents" placeholder="Search agent names"
                      value={agentSearch} onChange={event => {
                        setAgentName(""); setVerified(false); setAgentSearch(event.target.value);
                      }} />
                    {agentRead ? <p role="status">{agentRead}</p> : (
                      <Table className="agent-list">
                        <TableHeader><TableRow><TableHead>Agent</TableHead><TableHead>State</TableHead></TableRow></TableHeader>
                        <TableBody>
                          {visibleAgents.map(row => (
                            <TableRow className="cursor-pointer" key={row.name} onClick={() => selectEnrollment(row.name)} data-state={row.name === agentName ? "selected" : undefined}>
                              <TableCell>
                                <Button variant="ghost" className="h-auto max-w-full justify-start whitespace-normal p-1"
                                  data-testid={`enrollment-${row.name}`}
                                  onClick={event => {event.stopPropagation(); selectEnrollment(row.name);}}>
                                  <Bot /><span className="whitespace-nowrap">{row.name}</span><ChevronRight />
                                </Button>
                              </TableCell>
                              <TableCell><Badge variant="outline">{"current" in row ?
                                (row.current ? "Key mismatch" : "Pending") : "Enrolled"}</Badge></TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    )}
                    {!agentRead && !visibleAgents.length && <div role="status">
                      {agentSearch ? "No agents match this search." : agentFilter === "Pending" ?
                        "No pending enrollments. Refresh after the Operator sends one." : "No agents in this group."}
                      {agentSearch && <Button variant="link" onClick={() => setAgentSearch("")}>Clear search</Button>}
                    </div>}
                    <OutcomeBox id="agents-out" outcome={outcomes["agents-out"] ?? null} />
                  </CardContent>
                </Card>
                <Card className="min-w-0" data-testid="enrollment-detail">
                  <div className="px-5 xl:hidden" hidden={!agentName}>
                    <Button variant="outline" onClick={() => {
                      setAgentName("");
                      setVerified(false);
                      requestAnimationFrame(() => document.getElementById("agents-go")?.focus());
                    }}>← All agents</Button>
                  </div>
                  <CardHeader>
                    <CardTitle id="enrollment-keys" tabIndex={-1} className="break-all">{agentName || "Select an agent"}</CardTitle>
                    <CardDescription>Compare both fingerprints with the Operator through a separate trusted channel.</CardDescription>
                  </CardHeader>
                  <CardContent className="grid min-w-0 gap-4">
                    {!agentRead && agentName && <>
                      {approval && <p className="text-sm">Published by Operator · {fmtTime(approval.created_at)}</p>}
                      {approval?.current && <p role="alert" className="next-action text-destructive">
                        The enrolled keys differ. Stop and verify both accounts. Approval is blocked.
                      </p>}
                      {keyDetails(approval ?? agents.find(agent => agent.name === agentName))}
                      {approval?.current && <><h3 className="font-semibold">Enrolled keys</h3>{keyDetails(approval.current)}</>}
                      {approval && !approval.current ? <>
                        <p className="next-action">Enrollment lets this agent sign requests. Each share still requires your approval.</p>
                        <label className="flex items-start gap-2 text-sm">
                          <input type="checkbox" className="mt-1 size-4" data-testid="agent-verified"
                            checked={verified} onChange={event => setVerified(event.target.checked)} />
                          I compared both fingerprints with the Operator.
                        </label>
                        <Button data-testid="agent-approve-go" disabled={!verified || managing}
                          onClick={() => setConfirmation("approveAgent")}>Review enrollment</Button>
                      </> : agents.some(agent => agent.name === agentName) &&
                        <Button variant="outline" data-testid="agent-rm-go" disabled={managing}
                          onClick={() => setConfirmation("removeAgent")}>Remove enrollment</Button>}
                    </>}
                  </CardContent>
                </Card>
              </div>
            )}

            {view === "secrets" && (
              <Card>
                <CardHeader>
                  <CardTitle>Secrets</CardTitle>
                  <CardDescription>
                    Reveal shows a value for 15 seconds. It clears on Lock, blur,
                    Escape, navigation or cache expiry. No command runs with a token here.
                  </CardDescription>
                </CardHeader>
                <CardContent className="grid gap-3">
                  <div className="flex flex-wrap gap-2">
                    <Button
                      id="secrets-go"
                      data-testid="secrets-go"
                      variant="outline"
                      size="sm"
                      onClick={() => void loadSecrets()}
                    >
                      <RefreshCw /> Refresh
                    </Button>
                    <label className="min-w-36 flex-1">
                      <Input type="search" placeholder="Filter secret names" aria-label="Filter secret names"
                        value={secretQuery} onChange={event => {
                          clearReveal(); setSecretQuery(event.target.value);
                        }} />
                    </label>
                    <Button variant="outline" onClick={() => setView("import")}><Download /> Import</Button>
                    <Button data-testid="secret-create" onClick={() => editVersion()} disabled={managing}>
                      <Plus /> New secret
                    </Button>
                  </div>
                  {secretStale && <p role="status" className="next-action">
                    {secretListRead ? "The list needs a refresh. Read the current versions before editing." :
                      cacheValid ? "Reading names and versions…" : desktop ? "Refresh and enter your password in the macOS prompt to list names." : "Enter the password above and refresh to list names. Each action needs its own password."}
                  </p>}
                  {!secretStale && !visibleSecrets.length && <p role="status">{secretQuery ?
                    "No names match this filter." : "No secrets yet. Create a secret or import a file."}</p>}
                  {!secretStale && visibleSecrets.length > 0 && (
                    <div className="divide-y rounded-lg border" role="list" aria-label="Vault secrets">
                      {visibleSecrets.map(secret => (
                        <div key={secret.name} role="listitem" className="flex min-w-0 flex-wrap items-center gap-3 p-3"
                          data-testid={`secret-row-${secret.name}`}>
                          <div className="min-w-32 flex-1">
                            <strong className="break-all font-mono text-sm">{secret.name}</strong>
                            <div className="mt-1 text-xs text-muted-foreground">
                              v{secret.latest_version} · {secret.versions} versions · {fmtTime(secret.created_at)}
                            </div>
                          </div>
                          <div className="secret-actions flex flex-wrap items-center gap-2" role="group" aria-label={secret.name}>
                            <Button variant="outline" title="Reveal for 15 seconds" aria-label={"Reveal " + secret.name}
                              data-testid="secret-get-go" disabled={managing || !!readingSecret}
                              onClick={() => void revealSecret(secret.name)}>
                              <Eye /> Reveal
                            </Button>
                            <Button variant="outline" title="Update with a new version" aria-label={"Update " + secret.name}
                              data-testid="secret-update" disabled={managing} onClick={() => editVersion(secret.name)}>
                              <Pencil /> <span className="sm:hidden">Update</span>
                            </Button>
                            <Button variant="outline" className="text-destructive sm:ml-3" title="Delete all versions"
                              aria-label={"Delete " + secret.name} data-testid="secret-rm-go" disabled={managing}
                              onClick={() => {
                                clearReveal(); setDeleteName("");
                                setSecretName(secret.name); setConfirmation("removeSecret");
                              }}>
                              <Trash2 /> <span className="sm:hidden">Delete</span>
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                  {readingSecret && (
                    <div id="reveal-progress" role="status" className="next-action flex items-center justify-between">
                      Reading {readingSecret}…
                      <Button variant="outline" onClick={clearReveal}>Cancel</Button>
                    </div>
                  )}
                  <div
                    id="secret-reveal"
                    data-testid="secret-reveal"
                    hidden={revealed === null}
                    className="grid gap-2 rounded-md border border-primary/40 bg-primary/5 p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span id="reveal-name" className="font-mono text-xs text-muted-foreground">
                        {revealed?.name ?? ""}
                      </span>
                      <Button size="sm" variant="ghost" onClick={clearReveal}><EyeOff />
                        Hide value
                      </Button>
                    </div>
                    <pre id="reveal-value" className="whitespace-pre-wrap break-all font-mono text-sm">
                      {revealed?.value ?? ""}
                    </pre>
                  </div>
                  <OutcomeBox id="secrets-out" outcome={outcomes["secrets-out"] ?? null} />
                </CardContent>
              </Card>
            )}

            {view === "import" && (
              <Card>
                <CardHeader>
                  <CardTitle>Choose a source</CardTitle>
                  <CardDescription>Operators can see secret names. Check the names before you import.</CardDescription>
                </CardHeader>
                <CardContent className="grid gap-4">
                  <fieldset disabled={importing} className="grid min-w-0 gap-4">
                    <legend className="sr-only">Import source</legend>
                    <div className="flex flex-wrap gap-2">
                      {IMPORT_SOURCES.map(option =>
                        <Button key={option} size="sm" variant={source === option ? "default" : "outline"}
                          aria-pressed={source === option} onClick={() => {
                            if (source !== option) { clearImport(); setSource(option); }
                          }}>{option}</Button>)}
                    </div>
                    {desktop && (source === "Upload file" || source === "Paste .env") && (
                      <Button variant="outline" onClick={() => void previewImportFile(source === "Upload file" ? "choose" : "paste")}>
                        {source === "Upload file" ? "Choose .env file…" : "Preview .env from clipboard…"}
                      </Button>
                    )}
                    {!desktop && source === "Upload file" && (
                      <div className="grid justify-items-center gap-3 rounded-lg border border-dashed bg-background/40 p-6 text-sm"
                        onDragOver={event => event.preventDefault()}
                        onDrop={event => {
                          event.preventDefault();
                          const file = event.dataTransfer.files[0];
                          if (file && !importing) void previewImportFile(file);
                        }}>
                        <Download className="size-6 text-primary" />
                        Drop a .env file here to preview its names
                        <Button variant="outline" onClick={() => document.getElementById("import-file")?.click()}>
                          <FolderOpen /> Choose file
                        </Button>
                        <input hidden id="import-file" data-testid="import-file" type="file"
                          onChange={event => {
                            const file = event.target.files?.[0];
                            event.target.value = "";
                            if (file) void previewImportFile(file);
                          }} />
                      </div>
                    )}
                    {!desktop && source === "Paste .env" && (
                      <label className="grid gap-2 text-sm">
                        Paste one NAME=value pair per line. Only names appear in the preview.
                        <Textarea id="import-paste" autoComplete="off" spellCheck={false} value=""
                          placeholder="Paste your .env contents here to preview"
                          onBeforeInput={event => event.preventDefault()}
                          onDrop={event => event.preventDefault()}
                          onChange={event => { event.target.value = ""; }}
                          onPaste={event => {
                            event.preventDefault();
                            const text = event.clipboardData.getData("text/plain");
                            if (!importing) void previewImportFile(text);
                          }} />
                      </label>
                    )}
                    {source === "File path" && (
                      <div className="flex flex-wrap items-end gap-3">
                        <label className="grid min-w-0 flex-1 basis-52 gap-1 text-sm">
                          .env path on the Keyspout account
                          <Input id="import-path" data-testid="import-path" autoComplete="off" value={importPath}
                            onChange={event => { clearImport(); setImportPath(event.target.value); }} />
                        </label>
                        <Button id="import-preview-go" data-testid="import-preview-go" variant="outline"
                          disabled={!importPath.trim()} onClick={() => void importPathRun(true)}>Preview names</Button>
                      </div>
                    )}
                  </fieldset>
                  {source === "Bitwarden" && <BitwardenImport protectedVault busy={importing}
                    prepare={clearImport} submit={importBitwarden} viewSecrets={() => setView("secrets")} />}
                  {importing && <p role="status">{busy["import-preview"] ? "Reading names…" : "Working…"}</p>}
                  {importPreview && (
                    <div id="import-preview" data-testid="import-preview" className="rounded-md border p-3">
                      <div className="text-xs text-muted-foreground">
                        Review names from {importPreview.source}. Changed values create new versions.
                        {!importPreview.text && <p>Keyspout reads values from the path again at import time.</p>}
                      </div>
                      <div className="mt-2 max-h-40 overflow-auto font-mono text-sm">
                        {importPreview.names.map(name => <div className="border-b py-2" key={name}>{name}</div>)}
                        {!importPreview.names.length && "No names found"}
                      </div>
                      <div className="mt-2 flex flex-wrap gap-2">
                        <Button id={importPreview.text ? "import-stdin-go" : "import-go"}
                          data-testid={importPreview.text ? "import-stdin-go" : "import-go"}
                          disabled={importing || !importPreview.names.length}
                          onClick={() => void (importPreview.text ? commitImportPreview() : importPathRun(false))}>
                          Import {importPreview.names.length} {importPreview.names.length === 1 ? "secret" : "secrets"}
                        </Button>
                        <Button size="sm" variant="ghost" disabled={importing} onClick={clearImport}>
                          Clear preview
                        </Button>
                      </div>
                    </div>
                  )}
                  {outcomes["import-out"]?.ok && !importPreview && source !== "Bitwarden" && <div role="status" className="next-action">
                    Import complete. <Button variant="link" onClick={() => setView("secrets")}>Open secret list</Button>
                  </div>}
                  <OutcomeBox id="import-out" outcome={outcomes["import-out"] ?? null} />
                </CardContent>
              </Card>
            )}

            {view === "recovery" && (
              <>
                {(recoveryStaged ||
                  (typeof statusDoc?.["staged_migration"] === "string" && statusDoc["staged_migration"])) && (
                  <Card data-testid="recovery-staged-card" className="border-amber-500/50">
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2 text-amber-500">
                        Staged copy verified; cutover is incomplete.
                      </CardTitle>
                      <CardDescription>
                        {recoveryStaged
                          ? `The staged ${recoveryStaged.kind} at ${recoveryStaged.path} is verified. No agents, tokens or binding were published; cutover completes only after explicit setup adoption.`
                          : "A staged migration marker is present in this store. Review it and run setup to adopt or reset it explicitly."}
                      </CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-2 text-sm">
                      {recoveryStaged?.vault_id && (
                        <div>
                          <span className="text-muted-foreground">Vault id: </span>
                          <span className="break-all font-mono text-xs">{recoveryStaged.vault_id}</span>
                        </div>
                      )}
                      {recoveryStaged?.next && <p className="text-muted-foreground">{recoveryStaged.next}</p>}
                      {recoveryStaged && (
                        <div>
                          <Button
                            size="sm"
                            variant="outline"
                            data-testid="recovery-staged-clear"
                            onClick={() => setRecoveryStaged(null)}
                          >
                            Clear staged notice
                          </Button>
                        </div>
                      )}
                    </CardContent>
                  </Card>
                )}
                <Card>
                  <CardHeader>
                    <CardTitle>Create a backup</CardTitle>
                    <CardDescription>Choose a new file. Keyspout verifies the vault and leaves existing files untouched.</CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-4">
                    <RecoveryPath id="backup-out" label="New backup file" value={backupOut} change={path => { clearOutcome("backup-result"); setBackupOut(path); }} />
                    <Button className="justify-self-start" id="backup-go" data-testid="backup-go"
                      disabled={!backupOut.trim() || busy.backup} onClick={() => void doBackup()}>
                      <Archive /> {busy.backup ? "Verifying backup…" : "Write verified backup"}
                    </Button>
                    <OutcomeBox id="backup-result" outcome={outcomes["backup-result"] ?? null} />
                    <Separator />
                    <div>
                      <h3 className="font-semibold">Restore a backup</h3>
                      <p className="mt-1 text-sm text-muted-foreground">Choose the archive and a parent folder. Edit the new folder name if needed. Old tokens and private keys stay inactive.</p>
                    </div>
                    <RecoveryPath id="restore-archive" label="Backup archive" value={restoreArchive} change={setRestoreArchive} />
                    <RecoveryPath id="restore-into" label="New restore folder" value={restoreInto} change={setRestoreInto} suffix="keyspout-restored" />
                    <Button className="justify-self-start" id="restore-go" data-testid="restore-go" variant="outline"
                      disabled={!restoreArchive.trim() || !restoreInto.trim()} onClick={() => openRecoveryConfirm("restore")}>Review restore</Button>
                    <Separator />
                    <div>
                      <h3 className="font-semibold">Migrate a Personal vault</h3>
                      <p className="mt-1 text-sm text-muted-foreground">Stage a copy in a new folder. Your active vault stays in place until you switch.</p>
                    </div>
                    <RecoveryPath id="migrate-from" label="Personal vault folder" value={migrateFrom} change={setMigrateFrom} />
                    <RecoveryPath id="migrate-into" label="New Protected folder" value={migrateInto} change={setMigrateInto} suffix="keyspout-migrated" />
                    <Button className="justify-self-start" id="migrate-go" data-testid="migrate-go" variant="outline"
                      disabled={!migrateFrom.trim() || !migrateInto.trim()} onClick={() => openRecoveryConfirm("migrate")}>Review migration</Button>
                    <OutcomeBox id="recovery-out" outcome={outcomes["recovery-out"] ?? null} />
                    <Separator />
                    <div className="grid gap-2">
                      <div className="text-sm font-medium">Reset this Protected vault</div>
                      <p className="text-xs text-muted-foreground">
                        Keyspout verifies an encrypted backup before deleting the vault and Protected state.
                        It keeps your configuration and backups. Run ksp setup afterward to create a new vault.
                      </p>
                      <div>
                        <Button
                          id="reset-go"
                          data-testid="reset-go"
                          variant="destructive"
                          onClick={() => {
                            setResetError("");
                            setResetPhrase("");
                            setResetOpen(true);
                          }}
                        >
                          Reset vault…
                        </Button>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              </>
            )}

            {view === "maintenance" && (
              <>
                <Card>
                  <CardHeader>
                    <CardTitle>Sweep</CardTitle>
                    <CardDescription>
                      Sweep removes expired tokens and finished review files. The proof records what the sweep checked. Deletion is best effort.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-3">
                    <div>
                      <Button
                        id="sweep-go"
                        data-testid="sweep-go"
                        disabled={busy["sweep"] === true}
                        onClick={() => void doSweep()}
                      >
                        Run sweep now
                      </Button>
                    </div>
                    <p className="next-action">Last sweep · {typeof statusDoc?.["sweep_ran_at"] === "number" ? fmtTime(statusDoc.sweep_ran_at) : "Check status for proof"} · Interval {String(statusDoc?.["sweep_interval_secs"] ?? "unknown")} seconds</p>
                    {removedCount !== null && <p role="status">Last manual sweep removed {removedCount} expired artifacts.</p>}
                    <OutcomeBox id="sweep-out" outcome={outcomes["sweep-out"] ?? null} />
                  </CardContent>
                </Card>
                <Card>
                  <CardHeader>
                    <CardTitle>Team</CardTitle>
                    <CardDescription>
                      Team trust is not part of this release; the CLI explains why.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-3">
                    <div>
                      <Button
                        id="team-go"
                        data-testid="team-go"
                        variant="outline"
                        disabled={busy["team"] === true}
                        onClick={() => void doTeam()}
                      >
                        Ask the CLI
                      </Button>
                    </div>
                    <OutcomeBox id="team-out" outcome={outcomes["team-out"] ?? null} />
                  </CardContent>
                </Card>
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <ShieldCheck className="size-4" /> Security limits
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="grid gap-2 text-sm text-muted-foreground">
                    <p>Deletion and revocation are best effort, never an erasure guarantee.</p>
                    <p>Protected approval requires attendance and an explicit decision.</p>
                    <p>The password cache clears on Lock or expiry. {desktop && "Vault asks again before changes, approvals and reveals."}</p>
                  </CardContent>
                </Card>
              </>
            )}
          </div>
        </main>
      </div>

      <Dialog open={editSecret !== null} onOpenChange={open => {
        if (!open && !managing) { setEditSecret(null); setSecretValue(""); }
      }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="break-all">{editSecret === "new" ? "New secret" : "Update " + secretName}</DialogTitle>
            <DialogDescription>{editSecret === "new"
              ? "The Operator can see the name. An existing name stores a new version."
              : "This saves a new version. The current value stays hidden."}</DialogDescription>
          </DialogHeader>
          {editSecret === "new" && <label>Secret name
            <Input data-testid="secret-name" autoComplete="off" value={secretName}
              onChange={event => setSecretName(event.target.value)} />
          </label>}
          {desktop ? <p>Enter the new value in the secure macOS prompt after saving.</p> : <label>New value
            <Input data-testid="secret-value" type="password" autoComplete="new-password" value={secretValue}
              onChange={event => setSecretValue(event.target.value)} />
          </label>}
          {!desktop && !cacheValid && <label>Vault password for this action
            <Input type="password" autoComplete="off" value={actionPassword} onChange={event => setActionPassword(event.target.value)} />
          </label>}
          {editSecret === "new" && secrets.some(row => row.name === secretName.trim()) &&
            <p role="alert">That name exists. Use Update on its row to add a version.</p>}
          <OutcomeBox id="secret-editor-out" outcome={outcomes["secrets-out"] ?? null} />
          <DialogFooter>
            <Button variant="outline" disabled={managing} onClick={() => {setEditSecret(null); setSecretValue("");}}>Cancel</Button>
            <Button data-testid="secret-set-go" disabled={managing || (!desktop && !secretValue) || !secretName.trim() ||
              (editSecret === "new" && secrets.some(row => row.name === secretName.trim()))}
              onClick={async () => {
                setManaging(true);
                try { await storeSecret(); } finally { setManaging(false); }
              }}>{editSecret === "new" ? "Create secret" : "Save new version"}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={confirmation !== null} onOpenChange={open => {
        if (!open && !managing) { setConfirmation(null); setDeleteName(""); setVerified(false); }
      }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="break-all">{confirmation === "removeSecret" ? "Delete all versions of " + secretName :
              (confirmation === "removeAgent" ? "Remove enrollment for " : "Approve enrollment for ") + agentName}?</DialogTitle>
            <DialogDescription>{confirmation === "removeSecret" ? "Backups and issued tokens may still hold copies. This action cannot be undone here." :
              confirmation === "removeAgent" ? "This stops new shares. Fetched tokens keep working until expiry. The published request may reappear for review." :
              "Verify the recipient and signing fingerprints. This issues no token."}</DialogDescription>
          </DialogHeader>
          {confirmation === "approveAgent" && keyDetails(approval)}
          {confirmation === "removeSecret" && <>
            <label>Type the exact secret name to delete every version
              <Input autoComplete="off" data-testid="secret-delete-name" value={deleteName} onChange={event => setDeleteName(event.target.value)} />
            </label>
            {!desktop && !cacheValid && <label>Vault password for this action
              <Input type="password" autoComplete="off" value={actionPassword} onChange={event => setActionPassword(event.target.value)} />
            </label>}
          </>}
          <DialogFooter>
            <Button variant="outline" disabled={managing} onClick={() => {setConfirmation(null); setDeleteName(""); setVerified(false);}}>Cancel</Button>
            <Button id="confirm-management" variant={confirmation === "approveAgent" ? "default" : "destructive"}
              disabled={managing || (confirmation === "removeSecret" ? secretStale || deleteName !== secretName :
                !!agentRead || (confirmation === "approveAgent" && (!verified || !approval || !!approval.current)))}
              onClick={() => void commitManagement()}>
              {confirmation === "approveAgent" ? "Approve enrollment" : confirmation === "removeAgent" ? "Remove enrollment" : "Remove all versions"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={confirmKind !== null}
        onOpenChange={(next) => {
          if (!next) {
            setConfirmKind(null);
            setDialogError("");
          }
        }}
      >
        <DialogContent className="sm:max-w-xl" aria-describedby="protected-decision-description">
          <DialogHeader>
            <DialogTitle data-testid="dialog-protected-review-title">
              {confirmKind === "approve" ? "Approve request?" : "Deny request?"}
            </DialogTitle>
            <DialogDescription id="protected-decision-description">
              {confirmKind === "approve" ? "The Operator can fetch a sealed token for this agent after approval." :
                "Keyspout will record the denial. The agent will receive no token."}
            </DialogDescription>
          </DialogHeader>
          {reviewDoc && (
            <div className="grid gap-3 text-sm">
              <ReviewSummary doc={reviewDoc} />
              {!desktop && !cacheValid && (
                <label className="grid gap-1 text-xs text-muted-foreground">
                  Vault password (not cached; used once for this decision)
                  <Input
                    id="dialog-protected-review-password"
                    data-testid="dialog-protected-review-password"
                    type="password"
                    autoComplete="off"
                    value={actionPassword}
                    onChange={(event) => setActionPassword(event.target.value)}
                  />
                </label>
              )}
              {dialogError && (
                <p
                  data-testid="dialog-protected-review-error"
                  role="alert"
                  className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive"
                >
                  {dialogError}
                </p>
              )}
            </div>
          )}
          <DialogFooter>
            <Button
              variant="ghost"
              onClick={() => {
                setConfirmKind(null);
                setDialogError("");
              }}
            >
              Cancel
            </Button>
            <Button
              data-testid="dialog-protected-review-submit"
              variant={confirmKind === "deny" ? "destructive" : "default"}
              disabled={busy["decision"] === true}
              onClick={() => void submitDecision()}
            >
              {confirmKind === "approve" ? "Approve and issue token" : "Deny request"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={recoveryConfirm !== null}
        onOpenChange={(next) => {
          if (!next) {
            setRecoveryConfirm(null);
            setRecoveryError("");
          }
        }}
      >
        <DialogContent className="sm:max-w-xl" aria-describedby="protected-recovery-description">
          <DialogHeader>
            <DialogTitle data-testid="dialog-protected-recovery-title">
              {recoveryConfirm === "restore"
                ? "Restore a staged copy?"
                : "Stage a Personal migration?"}
            </DialogTitle>
            <DialogDescription id="protected-recovery-description">
              Nothing is written until you confirm. Restore and migration stage a verified copy only;
              they do not replace the live vault, publish agents, or revive old tokens and private keys.
            </DialogDescription>
          </DialogHeader>
          {recoveryConfirm !== null && (
            <div className="grid gap-2 text-sm">
              {recoveryConfirm === "restore" ? (
                <>
                  <div>
                    <span className="text-muted-foreground">Archive: </span>
                    <span className="break-all font-mono text-xs">{restoreArchive.trim()}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Fresh restore directory: </span>
                    <span className="break-all font-mono text-xs">{restoreInto.trim()}</span>
                  </div>
                </>
              ) : (
                <>
                  <div>
                    <span className="text-muted-foreground">Personal source: </span>
                    <span className="break-all font-mono text-xs">{migrateFrom.trim()}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Fresh Protected directory: </span>
                    <span className="break-all font-mono text-xs">{migrateInto.trim()}</span>
                  </div>
                </>
              )}
              <p className="text-xs text-muted-foreground">
                The destination must be a fresh directory. The source and any live installation stay untouched.
              </p>
              {!desktop && !cacheValid && (
                <label className="grid gap-1 text-xs text-muted-foreground">
                  Vault password (not cached; used once for this recovery step)
                  <Input
                    id="dialog-protected-recovery-password"
                    data-testid="dialog-protected-recovery-password"
                    type="password"
                    autoComplete="off"
                    value={actionPassword}
                    onChange={(event) => setActionPassword(event.target.value)}
                  />
                </label>
              )}
              {recoveryError && (
                <p
                  data-testid="dialog-protected-recovery-error"
                  role="alert"
                  className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive"
                >
                  {recoveryError}
                </p>
              )}
            </div>
          )}
          <DialogFooter>
            <Button
              variant="ghost"
              onClick={() => {
                setRecoveryConfirm(null);
                setRecoveryError("");
              }}
            >
              Cancel
            </Button>
            <Button
              data-testid="dialog-protected-recovery-submit"
              disabled={busy["recovery"] === true}
              onClick={() => void (recoveryConfirm === "restore" ? confirmRestore() : confirmMigrate())}
            >
              {recoveryConfirm === "restore" ? "Restore staged copy" : "Stage migration"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={resetOpen}
        onOpenChange={(next) => {
          if (!next) {
            setResetOpen(false);
            setResetError("");
            setResetPhrase("");
          }
        }}
      >
        <DialogContent className="sm:max-w-xl" aria-describedby="protected-reset-description">
          <DialogHeader>
            <DialogTitle data-testid="dialog-protected-reset-title">Reset this Protected vault?</DialogTitle>
            <DialogDescription id="protected-reset-description">
              A full encrypted backup is written and verified first, then the vault and Protected state are
              deleted. Configuration and backups are kept. Old tokens, agent keys and bindings are not
              restored.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-2 text-sm">
            <p className="text-xs text-muted-foreground">
              Type <span className="font-mono font-semibold">reset</span> to confirm. Nothing is deleted
              until you press the reset button.
            </p>
            <label className="grid gap-1 text-xs text-muted-foreground">
              Confirmation phrase
              <Input
                id="reset-phrase"
                data-testid="reset-phrase"
                autoComplete="off"
                value={resetPhrase}
                onChange={(event) => setResetPhrase(event.target.value)}
              />
            </label>
            {!desktop && !cacheValid && (
              <label className="grid gap-1 text-xs text-muted-foreground">
                Vault password (not cached; used once for this reset)
                <Input
                  id="dialog-protected-reset-password"
                  data-testid="dialog-protected-reset-password"
                  type="password"
                  autoComplete="off"
                  value={actionPassword}
                  onChange={(event) => setActionPassword(event.target.value)}
                />
              </label>
            )}
            {resetError && (
              <p
                data-testid="dialog-protected-reset-error"
                role="alert"
                className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive"
              >
                {resetError}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button
              variant="ghost"
              onClick={() => {
                setResetOpen(false);
                setResetError("");
                setResetPhrase("");
              }}
            >
              Cancel
            </Button>
            <Button
              data-testid="dialog-protected-reset-submit"
              variant="destructive"
              disabled={resetPhrase.trim() !== "reset" || busy["reset"] === true}
              onClick={() => void confirmReset()}
            >
              Reset vault
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
