import { BitwardenImport } from "./BitwardenImport";
import { useRef } from "react";
import { useEffect, useMemo, useState, type ReactElement } from "react";
import {
  ArrowLeft, ArrowRight, Ban, Check, Eye, EyeOff, FileKey, Clock3,
  Download,
  KeyRound,
  LayoutDashboard,
  Lock,
  RefreshCw,
  Settings,
  Share2,
  ShieldCheck,
  Terminal,
  Users,
  UsersRound,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ApiError, api, asArray, errorMessage, fmtTime, invoke, splitCommand, type Answer } from "./api";

type View = "overview" | "secrets" | "import" | "agents" | "shares" | "run" | "sweep" | "team" | "setup";

interface OutcomeState {
  ok: boolean;
  head: string;
  body: string;
}

interface StatusDoc {
  home?: string;
  vault_id?: string;
  unlocked?: boolean;
  secrets?: number | null;
  agents?: string[];
  sweep_interval_secs?: number | null;
  sweep_ran_at?: number | null;
  mode?: string;
}

interface SecretInfo {
  name: string;
  versions: number;
  latest_version: number;
  created_at?: number;
  source?: string;
}

interface AgentInfo {
  name: string;
  public: string;
  created_at?: number;
}

interface TokenInfo {
  ephemeral?: string;
  path: string;
  name?: string;
  agent?: string | null;
  status?: string;
  expires_at?: number;
  uses?: number;
  remaining_uses?: number;
  valid?: boolean;
  error?: string;
}

interface PreviewState {
  source: string;
  names: string[];
  text: string;
}

const VIEW_META: Record<View, { title: string; desc: string }> = {
  overview: { title: "Overview", desc: "Your vault, agent keys and the sweep schedule at a glance." },
  secrets: { title: "Secrets", desc: "Store, inspect and remove the values in this vault." },
  import: { title: "Import secrets", desc: "Review the names before you write to your Personal vault." },
  agents: { title: "Agents", desc: "The public keys a share can be addressed to." },
  shares: { title: "Shares", desc: "Write a sealed token for one agent, inspect it, or revoke one." },
  run: { title: "Run", desc: "Deliver a shared secret to a child process through its environment." },
  sweep: { title: "Maintenance", desc: "Clean expired tokens, inspect the proof a share is admitted against, and reset." },
  team: { title: "Team", desc: "Team trust is not in this release; the CLI explains why." },
  setup: { title: "Setup", desc: "Create the vault, the first agent and the sweep schedule." },
};

const NAV: { id: View; label: string; icon: ReactElement; group: string }[] = [
  { id: "overview", label: "Overview", icon: <LayoutDashboard className="size-4" />, group: "Workspace" },
  { id: "secrets", label: "Secrets", icon: <KeyRound className="size-4" />, group: "Workspace" },
  { id: "import", label: "Import", icon: <Download className="size-4" />, group: "Workspace" },
  { id: "agents", label: "Agents", icon: <UsersRound className="size-4" />, group: "Workspace" },
  { id: "shares", label: "Shares", icon: <Share2 className="size-4" />, group: "Workspace" },
  { id: "run", label: "Run", icon: <Terminal className="size-4" />, group: "Workspace" },
  { id: "sweep", label: "Maintenance", icon: <RefreshCw className="size-4" />, group: "Administration" },
  { id: "team", label: "Team", icon: <Users className="size-4" />, group: "Administration" },
  { id: "setup", label: "Setup", icon: <Settings className="size-4" />, group: "Administration" },
];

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
          <pre>{outcome.body}</pre>
        </>
      )}
    </div>
  );
}

export function App(): ReactElement {
  const [view, setView] = useState<View>("overview");
  const [ready, setReady] = useState(false);
  const [setup, setSetup] = useState(false);
  const [unlocked, setUnlocked] = useState(false);
  const [status, setStatus] = useState<StatusDoc>({});
  const [secrets, setSecrets] = useState<SecretInfo[]>([]);
  const [agents, setAgents] = useState<AgentInfo[]>([]);
  const [tokens, setTokens] = useState<TokenInfo[]>([]);
  const [outcomes, setOutcomes] = useState<Record<string, OutcomeState>>({});
  const [revealed, setRevealed] = useState<{ name: string; value: string } | null>(null);
  const [busy, setBusy] = useState<Record<string, boolean>>({});
  const [lastToken, setLastToken] = useState("");
  const [tokenDetail, setTokenDetail] = useState<TokenInfo | null>(null);
  const [tokenDetailError, setTokenDetailError] = useState("");

  const [unlockPw, setUnlockPw] = useState("");
  const [setupPw, setSetupPw] = useState("");
  const [setupPw2, setSetupPw2] = useState("");
  const [setupAgent, setSetupAgent] = useState("cursor");
  const [setupInterval, setSetupInterval] = useState("3600");
  const [setupScheduler, setSetupScheduler] = useState(true);

  const [importPath, setImportPath] = useState("");
  const [preview, setPreview] = useState<PreviewState | null>(null);
  const [previewSourceName, setPreviewSourceName] = useState("");

  const [setName, setSetName] = useState("");
  const [setValue, setSetValue] = useState("");
  const [backupReceipt, setBackupReceipt] = useState("");
  const [freshVault, setFreshVault] = useState(false);
  const [pendingRevoke, setPendingRevoke] = useState<TokenInfo | null>(null);
  const [removedToken, setRemovedToken] = useState("");
  const [secretFilter, setSecretFilter] = useState("");

  const [agentName, setAgentName] = useState("");

  const [shareName, setShareName] = useState("");
  const [shareAgent, setShareAgent] = useState("");
  const [shareDuration, setShareDuration] = useState("1h");
  const [shareUses, setShareUses] = useState("1");
  const [shareOutPath, setShareOutPath] = useState("");
  const [revokePath, setRevokePath] = useState("");

  const [runToken, setRunToken] = useState("");
  const [runAgent, setRunAgent] = useState("");
  const [runCommand, setRunCommand] = useState("");

  const [teamOp, setTeamOp] = useState("list");
  const [teamName, setTeamName] = useState("");

  const [resetConfirm, setResetConfirm] = useState("");

  const setBusyKey = (key: string, value: boolean): void => {
    setBusy((prev) => ({ ...prev, [key]: value }));
  };

  const showOutcome = (key: string, ans: Answer, okHead?: string): void => {
    const head = ans.ok ? (okHead ?? "Done") : `Refused (exit ${ans.exit})`;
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

  function focusReveal(name: string): void {
    requestAnimationFrame(() => document.querySelector<HTMLElement>(`[data-testid="reveal-${name}"]`)?.focus());
  }

  const revealGeneration = useRef(0);
  const hideReveal = (): void => {
    revealGeneration.current++;
    setRevealed(null);
  };

  useEffect(() => {
    const onBlur = (): void => hideReveal();
    const onKey = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        setPendingRevoke(null);
        const name = document.getElementById("reveal-name")?.textContent;
        hideReveal();
        if (name) focusReveal(name);
      }
    };
    window.addEventListener("blur", onBlur);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("keydown", onKey);
    };
  }, []);

  const canView = (candidate: View): boolean => {
    if (!setup) return candidate === "setup";
    if (!unlocked) return candidate === "overview";
    return true;
  };

  const [importResult, setImportResult] = useState("");
  const importStep = preview ? 1 : importResult ? 2 : 0;
  const importBusy = Boolean(busy["import"] || busy["import-stdin"] || busy["preview"] || busy["import-bw"]);
  const [namesAvailable, setNamesAvailable] = useState(false);
  const storedNames = useMemo(() => new Set(secrets.map(secret => secret.name)), [secrets]);
  const newNames = preview?.names.filter(name => !storedNames.has(name)).length ?? 0;
  const previewGeneration = useRef(0);
  const clearPreview = () => {
    previewGeneration.current++;
    setPreview(null);
    setPreviewSourceName("");
    const input = document.getElementById("import-file") as HTMLInputElement | null;
    if (input) input.value = "";
  };

  function resetImport(): void {
    clearPreview();
    setImportPath("");
    setImportResult("");
    clearOutcome("import-out");
    clearOutcome("import-partial");
  }

  function finishImport(ans: Answer, generation: number): void {
    if (generation !== previewGeneration.current) return;
    clearPreview();
    showOutcome("import-out", ans);
    if (!ans.ok) showError("import-partial", "Some changes may have been saved. Check Secrets before trying again.");
    if (ans.ok) setImportResult(`${ans.document?.["imported"]} imported · ${ans.document?.["unchanged"]} unchanged`);
  }

  const goTo = (next: View): void => {
    if (view === "import" && next !== view) resetImport();
    if (view === "secrets" && next !== view) setSetValue("");
    if (view === "shares" && next !== view) { setPendingRevoke(null); setRemovedToken(""); }
    if (!canView(next)) return;
    hideReveal();
    setView(next);
  };

  useEffect(() => {
    if (!ready) return;
    if (view === "import" && (!setup || !unlocked)) resetImport();
    if (!setup && view !== "setup") setView("setup");
    else if (setup && !unlocked && view !== "overview") setView("overview");
  }, [ready, setup, unlocked, view]);

  const tokenEpoch = useRef(0);
  const tokenRequest = useRef<Promise<void> | null>(null);
  const [staleTokens, setStaleTokens] = useState(false);

  // Serialize list calls so a slow poll cannot overwrite a later mutation.
  const reloadTokens = async (): Promise<void> => {
    const epoch = tokenEpoch.current;
    while (tokenRequest.current) await tokenRequest.current;
    if (epoch !== tokenEpoch.current) return;
    const load = async () => {
      try {
        const result = await invoke(["token", "list"]);
        if (epoch !== tokenEpoch.current) return;
        setStaleTokens(!result.ok);
        if (!result.ok) {
          showOutcome("share-out", result);
          return;
        }
        const rows = asArray<TokenInfo>(result.document?.["tokens"]);
        setTokens(rows);
        setTokenDetail(previous => previous && tokens.some(t => t.path === previous.path)
          ? rows.find(t => t.path === previous.path && t.ephemeral === previous.ephemeral) ?? null : previous);
        setPendingRevoke(previous => previous && tokens.some(t => t.path === previous.path)
          && !rows.some(t => t.path === previous.path && t.status === "active" && t.ephemeral === previous.ephemeral)
          ? null : previous);
        const inactive = (path: string) => rows.some(row => row.path === path && row.status !== "active");
        setLastToken(path => inactive(path) ? "" : path);
        setRunToken(path => inactive(path) ? "" : path);
      } catch (error) {
        if (epoch === tokenEpoch.current) {
          setStaleTokens(true);
          showError("share-out", errorMessage(error));
        }
      }
    };
    tokenRequest.current = load();
    try {
      await tokenRequest.current;
    } finally {
      tokenRequest.current = null;
    }
  };

  useEffect(() => {
    if (!unlocked || view !== "shares") return;
    const update = () => {
      if (!document.hidden) void reloadTokens();
    };
    update();
    document.addEventListener("visibilitychange", update);
    return () => {
      tokenEpoch.current++;
      document.removeEventListener("visibilitychange", update);
    };
  }, [unlocked, view]);

  useEffect(() => {
    if (!unlocked || view !== "shares" || document.hidden) return;
    const now = Date.now();
    const delays = tokens.filter(row => row.status === "active" && row.expires_at)
      .map(row => Math.max(1000, Number(row.expires_at) * 1000 - now));
    const timer = window.setTimeout(() => {
      if (document.hidden) return;
      setPendingRevoke(previous => previous?.expires_at && previous.expires_at * 1000 <= Date.now() ? null : previous);
      setTokens(rows => rows.map(row => row.expires_at && row.expires_at * 1000 <= Date.now()
        ? { ...row, status: "expired" } : row));
      void reloadTokens();
    }, delays.reduce((a,b) => Math.min(a,b), 15000));
    return () => window.clearTimeout(timer);
  }, [tokens, unlocked, view]);

  async function refresh(): Promise<void> {
    hideReveal();
    try {
      const ans = await invoke(["status"]);
      if (!ans.ok) {
        if (/not set up/.test(ans.stderr)) {
          setSetup(false);
          setUnlocked(false);
          setSecrets([]);
          setAgents([]);
          setTokens([]);
          clearOutcome("status-out");
          clearOutcome("reset-out");
          setReady(true);
          return;
        }
        showOutcome("status-out", ans);
        setReady(true);
        return;
      }
      const doc = (ans.document ?? {}) as StatusDoc;
      setStatus(doc);
      setSetup(true);
      const isUnlocked = Boolean(doc.unlocked);
      setUnlocked(isUnlocked);
      clearOutcome("status-out");
      if (!isUnlocked) {
        setSecrets([]);
        setAgents([]);
        setTokens([]);
        setReady(true);
        return;
      }
      const list = await invoke(["secret", "list"]);
      setNamesAvailable(list.ok);
      if (list.ok) setSecrets(asArray<SecretInfo>(list.document?.["secrets"]));
      else {
        setSecrets([]);
        showOutcome("secrets-out", list);
      }
      const agentList = await invoke(["agent", "list"]);
      if (agentList.ok) setAgents(asArray<AgentInfo>(agentList.document?.["agents"]));
      else {
        setAgents([]);
        showOutcome("agents-out", agentList);
      }
      await reloadTokens();
      setReady(true);
    } catch (error) {
      setReady(true);
      showError("status-out", errorMessage(error));
    }
  }

  useEffect(() => {
    void refresh();
    // Initial load only; handlers call refresh explicitly afterwards.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function runUnlock(): Promise<void> {
    setBusyKey("unlock", true);
    try {
      await api("/api/unlock", { password: unlockPw });
      setUnlockPw("");
      clearOutcome("unlock-out");
      await refresh();
    } catch (error) {
      const doc = error instanceof ApiError ? error.doc : {};
      const message = typeof doc["stderr"] === "string" ? doc["stderr"] : errorMessage(error);
      showError("unlock-out", message);
    } finally {
      setBusyKey("unlock", false);
    }
  }

  async function runLock(): Promise<void> {
    setBusyKey("lock", true);
    try {
      await api("/api/lock", {});
      setUnlocked(false);
      setSecrets([]);
      setAgents([]);
      tokenEpoch.current++;
      setTokens([]);
      setTokenDetail(null);
      hideReveal();
      setLastToken("");
      setPendingRevoke(null);
      setBackupReceipt("");
      setFreshVault(false);
      setSetValue("");
      resetImport();
      for (const key of [
        "secrets-out",
        "agents-out",
        "share-out",
        "revoke-out",
        "import-out",
        "run-out",
        "team-out",
        "reset-out",
        "token-out",
      ]) {
        clearOutcome(key);
      }
      setReady(true);
      await refresh();
    } catch (error) {
      showError("status-out", errorMessage(error));
    } finally {
      setBusyKey("lock", false);
    }
  }

  async function runSetup(): Promise<void> {
    const pw = setupPw;
    const pw2 = setupPw2;
    const agent = setupAgent.trim() || "cursor";
    const interval = setupInterval.trim() || "3600";
    if (!pw) {
      showError("setup-out", "the vault password cannot be empty");
      return;
    }
    if (pw !== pw2) {
      showError("setup-out", "the two passwords do not match");
      return;
    }
    if (!/^[0-9]+$/.test(interval) || Number(interval) < 1) {
      showError("setup-out", "the sweep interval must be a whole number of seconds, at least 1");
      return;
    }
    const args = ["setup", "--agent", agent, "--interval-secs", interval];
    if (!setupScheduler) args.push("--no-scheduler");
    setBusyKey("setup", true);
    try {
      const ans = await invoke(args, { password: pw });
      setSetupPw("");
      setSetupPw2("");
      if (!ans.ok) {
        showOutcome("setup-out", ans);
        return;
      }
      clearOutcome("setup-out");
      if (backupReceipt) setFreshVault(true);
      await refresh();
      setView("overview");
    } catch (error) {
      showError("setup-out", errorMessage(error));
    } finally {
      setBusyKey("setup", false);
    }
  }

  async function runImportPath(): Promise<void> {
    const path = importPath.trim();
    if (!path) {
      showError("import-out", "ksp: give a .env file: ksp import ./path/to/.env");
      return;
    }
    const generation = previewGeneration.current;
    setBusyKey("import", true);
    try {
      if (!preview || preview.text || previewSourceName !== path) return;
      const ans = await invoke(["import", "--reviewed", path], { stdin: JSON.stringify(preview.names) });
      finishImport(ans, generation);
      await refresh();
    } catch (error) {
      showError("import-out", errorMessage(error));
    } finally {
      setBusyKey("import", false);
    }
  }

  async function runImportBitwarden(): Promise<Answer | null> {
    const generation = previewGeneration.current;
    setBusyKey("import-bw", true);
    try {
      const ans = await invoke(["import", "--from", "bitwarden"]);
      if (generation !== previewGeneration.current) return null;
      showOutcome("import-out", ans);
      if (ans.ok) await refresh();
      return ans;
    } catch (error) {
      if (generation === previewGeneration.current) showError("import-out", errorMessage(error));
      return null;
    } finally {
      setBusyKey("import-bw", false);
    }
  }

  async function previewImportPath(): Promise<void> {
    const path = importPath.trim();
    if (!path) {
      showError("import-out", "ksp: give a .env file: ksp import --preview ./path/to/.env");
      return;
    }
    clearOutcome("import-partial");
    clearOutcome("import-out");
    const generation = ++previewGeneration.current;
    setPreview(null);
    setPreviewSourceName("");
    setBusyKey("preview", true);
    try {
      const ans = await invoke(["import", "--preview", path]);
      if (generation !== previewGeneration.current) return;
      if (!ans.ok) {
        showOutcome("import-out", ans);
        setPreview(null);
        return;
      }
      const names = asArray<string>(ans.document?.["names"]);
      const source = typeof ans.document?.["source"] === "string" ? ans.document["source"] : path;
      setPreview({ source, names, text: "" });
      setPreviewSourceName(path);
      clearOutcome("import-out");
    } catch (error) {
      if (generation === previewGeneration.current) showError("import-out", errorMessage(error));
    } finally {
      setBusyKey("preview", false);
    }
  }

  async function previewImportFile(file: File): Promise<void> {
    clearOutcome("import-partial");
    clearOutcome("import-out");
    const generation = ++previewGeneration.current;
    setPreview(null);
    setPreviewSourceName("");
    setBusyKey("preview", true);
    try {
      if (file.size > 256 * 1024) {
        showError("import-out", "This upload exceeds 256 KiB. Enter its local path and choose Preview path.");
        return;
      }
      const text = await file.text();
      if (generation !== previewGeneration.current) return;
      if (new TextEncoder().encode(JSON.stringify({ args: ["import", "--preview", "--stdin"], stdin: text })).length > 256 * 1024) {
        showError("import-out", "The encoded file exceeds the upload limit. Enter its path to preview it.");
        return;
      }
      const ans = await invoke(["import", "--preview", "--stdin"], { stdin: text });
      if (generation !== previewGeneration.current) return;
      if (!ans.ok) {
        showOutcome("import-out", ans);
        setPreview(null);
        return;
      }
      const names = asArray<string>(ans.document?.["names"]);
      setImportPath("");
      setPreview({ source: `upload:${file.name}`, names, text });
      setPreviewSourceName(file.name);
      clearOutcome("import-out");
    } catch (error) {
      if (generation === previewGeneration.current) showError("import-out", errorMessage(error));
    } finally {
      setBusyKey("preview", false);
    }
  }

  async function commitPreview(): Promise<void> {
    if (!preview) {
      showError("import-out", "preview a .env file before importing");
      return;
    }
    const generation = previewGeneration.current;
    setBusyKey("import-stdin", true);
    try {
      const ans = await invoke(["import", "--stdin"], { stdin: preview.text });
      finishImport(ans, generation);
      await refresh();
    } catch (error) {
      showError("import-out", errorMessage(error));
    } finally {
      setBusyKey("import-stdin", false);
    }
  }

  async function revealSecret(name: string): Promise<void> {
    hideReveal();
    const generation = revealGeneration.current;
    const ans = await invoke(["secret", "get", name]);
    if (generation !== revealGeneration.current) return;
    if (!ans.ok) {
      showOutcome("secrets-out", ans);
      hideReveal();
      return;
    }
    const value =
      typeof ans.document?.["value"] === "string" ? ans.document["value"] : ans.stdout;
    setRevealed({ name, value });
    clearOutcome("secrets-out");
  }

  async function removeSecret(name: string): Promise<void> {
    if (
      !window.confirm(
        `Remove "${name}"?\n\nThis removes every version from this vault. Deletion is best effort: a copy already taken elsewhere stays decryptable.`,
      )
    ) {
      return;
    }
    const ans = await invoke(["secret", "rm", name]);
    showOutcome("secrets-out", ans);
    hideReveal();
    await refresh();
  }

  async function storeSecret(): Promise<void> {
    const name = setName;
    if (!/^[a-zA-Z0-9._-]{1,128}$/.test(name)) {
      showError("secrets-out", "Use 1 to 128 letters, digits, dots, hyphens or underscores.");
      return;
    }
    setBusyKey("set", true);
    try {
      const ans = await invoke(["secret", "set", name], { stdin: setValue });
      setSetValue("");
      if (ans.ok) {
        setSetName("");
        setSecretFilter("");
      }
      showOutcome("secrets-out", ans, `Stored ${name}`);
      await refresh();
    } catch (error) {
      showError("secrets-out", errorMessage(error));
    } finally {
      setBusyKey("set", false);
    }
  }

  async function addAgent(): Promise<void> {
    const name = agentName.trim();
    if (!name) {
      showError("agents-out", "ksp: an agent needs a name");
      return;
    }
    setBusyKey("agent", true);
    try {
      const ans = await invoke(["agent", "add", name]);
      setAgentName("");
      showOutcome("agents-out", ans);
      await refresh();
    } catch (error) {
      showError("agents-out", errorMessage(error));
    } finally {
      setBusyKey("agent", false);
    }
  }

  async function removeAgent(name: string): Promise<void> {
    if (
      !window.confirm(
        `Remove agent "${name}"?\n\nShares already written to its key keep working until they expire.`,
      )
    ) {
      return;
    }
    const ans = await invoke(["agent", "rm", name]);
    showOutcome("agents-out", ans);
    await refresh();
  }

  async function createShare(): Promise<void> {
    hideReveal();
    clearOutcome("share-out");
    const name = shareName.trim();
    const agent = shareAgent.trim();
    const duration = shareDuration.trim() || "1h";
    const uses = shareUses.trim() || "1";
    const out = shareOutPath.trim();
    if (!name || !agent) {
      showError("share-out", "ksp: a share needs a secret name and an agent");
      return;
    }
    const args = ["share", name, "--with", agent, "--for", duration, "--uses", uses];
    if (out) args.push("--out", out);
    setBusyKey("share", true);
    try {
      const ans = await invoke(args);
      showOutcome("share-out", ans);
      if (ans.ok && ans.document) {
        const token = typeof ans.document["token"] === "string" ? ans.document["token"] : "";
        setRemovedToken("");
        setLastToken(token);
        setRevokePath(token);
        await reloadTokens();
      }
    } catch (error) {
      showError("share-out", errorMessage(error));
    } finally {
      setBusyKey("share", false);
    }
  }

  async function inspectToken(path: string): Promise<void> {
    if (tokenDetail?.path === path) {
      setTokenDetail(null);
      return;
    }
    setTokenDetailError("");
    setBusyKey("inspect", true);
    try {
      const ans = await invoke(["token", "inspect", path]);
      if (!ans.ok) {
        setTokenDetail(null);
        setTokenDetailError(ans.stderr.trim() || "could not inspect this token");
        return;
      }
      const token = ans.document?.["token"];
      setTokenDetail(
        token !== null && typeof token === "object" && !Array.isArray(token)
          ? (token as TokenInfo)
          : null,
      );
    } catch (error) {
      setTokenDetail(null);
      setTokenDetailError(errorMessage(error));
    } finally {
      setBusyKey("inspect", false);
    }
  }

  async function revokeToken(target = revokePath, expected?: string): Promise<void> {
    const path = target.trim();
    if (!path) {
      showError("revoke-out", "ksp: give the token path to revoke");
      return;
    }
    setBusyKey("revoke", true);
    try {
      const current = await invoke(["token", "inspect", path]);
      if (!current.ok) {
        setPendingRevoke(null);
        showOutcome("revoke-out", current);
        return;
      }
      const detail = current.document?.["token"] as TokenInfo;
      const selected = tokens.find(row => row.path === path);
      if (!detail?.ephemeral || (selected && selected.ephemeral !== detail.ephemeral)) {
        setPendingRevoke(null);
        showError("revoke-out", "This token changed. Review the current share.");
        return;
      }
      if (!expected) {
        if (detail.status !== "active") {
          showError("revoke-out", "Only active tokens can be revoked here.");
          return;
        }
        clearOutcome("revoke-out");
        setPendingRevoke({ ...detail, path });
        requestAnimationFrame(() => document.getElementById("revoke-cancel")?.focus());
        return;
      }
      setPendingRevoke(null);
      if (detail.ephemeral !== expected || detail.status !== "active") {
        showError("revoke-out", "Token changed or expired. Refresh and inspect it again.");
        return;
      }
      const ans = await invoke(["revoke", path, "--expected-ephemeral", detail.ephemeral]);
      showOutcome("revoke-out", ans);
      if (ans.ok) {
        setRemovedToken(detail.name ?? path);
        setRevokePath("");
        setLastToken(value => value === path ? "" : value);
        setRunToken(value => value === path ? "" : value);
        setTokenDetail(null);
      }
    } catch (error) {
      showError("revoke-out", errorMessage(error));
    } finally {
      setBusyKey("revoke", false);
      await reloadTokens();
    }
  }

  async function runTokenCommand(): Promise<void> {
    const tokenPath = runToken.trim();
    const agent = runAgent.trim();
    const parts = splitCommand(runCommand);
    if (!tokenPath) {
      showError("run-out", "ksp: give the token path to open");
      return;
    }
    if (!parts.length) {
      showError("run-out", "ksp: nothing to run: put a command in the command box");
      return;
    }
    const args = ["run", "--token", tokenPath];
    if (agent) args.push("--agent", agent);
    args.push("--");
    args.push(...parts);
    setBusyKey("run", true);
    try {
      const ans = await invoke(args);
      showOutcome("run-out", ans, ans.ok ? "Ran (exit 0)" : undefined);
      await reloadTokens();
    } catch (error) {
      showError("run-out", errorMessage(error));
    } finally {
      setBusyKey("run", false);
    }
  }

  async function runSweep(): Promise<void> {
    setBusyKey("sweep", true);
    try {
      const ans = await invoke(["sweep"]);
      showOutcome("sweep-out", ans);
      await refresh();
    } catch (error) {
      showError("sweep-out", errorMessage(error));
    } finally {
      setBusyKey("sweep", false);
    }
  }

  async function resetVault(): Promise<void> {
    if (resetConfirm !== "reset") {
      showError("reset-out", "Type reset in the box before resetting the vault.");
      return;
    }
    setBusyKey("reset", true);
    try {
      const ans = await invoke(["setup", "--reset", "--confirm", "reset"]);
      if (!ans.ok) {
        showOutcome("reset-out", ans);
        return;
      }
      setResetConfirm("");
      await refresh();
      setBackupReceipt(String(ans.document?.["reset_backup"] ?? ""));
      setSetValue("");
      setSecretFilter("");
      setSetName("");
      setFreshVault(false);
      setView("setup");
    } catch (error) {
      showError("reset-out", errorMessage(error));
    } finally {
      setBusyKey("reset", false);
    }
  }

  async function runTeam(): Promise<void> {
    const op = teamOp;
    const name = teamName.trim();
    if (op !== "list" && !name) {
      showError("team-out", "ksp: give a team name");
      return;
    }
    const args = ["team", op];
    if (op !== "list") args.push(name);
    setBusyKey("team", true);
    try {
      const ans = await invoke(args);
      showOutcome("team-out", ans);
    } catch (error) {
      showError("team-out", errorMessage(error));
    } finally {
      setBusyKey("team", false);
    }
  }

  const filteredSecrets = useMemo(
    () =>
      secrets.filter((secret) =>
        `${secret.name} ${secret.source ?? ""}`.toLowerCase().includes(secretFilter.toLowerCase()),
      ),
    [secrets, secretFilter],
  );

  const stateLabel = !setup ? "not set up" : unlocked ? "unlocked" : "locked";
  const meta = VIEW_META[view];
  const summary = !setup
    ? { next: "Set up a vault to store your first secret." }
    : unlocked
      ? {
          next:
            secrets.length === 0
              ? "Import a .env file or store your first secret."
              : agents.length === 0
                ? "Add an agent identity before sharing a secret."
                : "Everything is ready. Share a secret or run a sweep.",
        }
      : { next: "Unlock the vault with your password to continue." };
  const sweepFresh =
    unlocked && status.sweep_ran_at
      ? Date.now() / 1000 - status.sweep_ran_at <
        2 * (status.sweep_interval_secs ?? 3600)
      : false;

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-background text-foreground">
      <header className="flex min-h-12 shrink-0 flex-wrap items-center justify-between gap-3 border-b px-4 py-2">
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex size-7 items-center justify-center rounded-md bg-primary text-[10px] font-bold text-primary-foreground">
            KS
          </span>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold">Keyspout</div>
            <div className="truncate text-[11px] text-muted-foreground">Personal vault</div>
          </div>
          <Badge variant="outline" className="text-primary">
            Personal
          </Badge>
        </div>
        <div className="flex items-center gap-2">
          <span
            id="state-chip"
            data-testid="state-chip"
            role="status"
            aria-live="polite"
            className={
              unlocked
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
            hidden={!unlocked}
            disabled={busy["lock"] === true}
            onClick={() => void runLock()}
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
            {NAV.map((item, index) => {
              const active = view === item.id;
              const showGroup = index === 0 || NAV[index - 1]?.group !== item.group;
              const allowed = canView(item.id);
              return (
                <div key={item.id} className="contents md:block">
                  {item.group === "Administration" && showGroup && (
                    <div className="hidden px-4 pb-2 pt-4 text-[11px] font-medium uppercase tracking-wide text-muted-foreground md:block">
                      Administration
                    </div>
                  )}
                  <button
                    type="button"
                    data-testid={`nav-${item.id}`}
                    data-view={item.id}
                    aria-current={active ? "page" : undefined}
                    disabled={!allowed}
                    onClick={() => goTo(item.id)}
                    className={
                      active
                        ? "relative flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-md bg-accent px-3 py-2 text-left text-sm font-medium text-accent-foreground md:w-full md:rounded-none md:px-4 md:py-2.5"
                        : "relative flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-md px-3 py-2 text-left text-sm text-muted-foreground hover:bg-accent/40 hover:text-foreground disabled:pointer-events-none disabled:opacity-40 md:w-full md:rounded-none md:px-4 md:py-2.5"
                    }
                  >
                    {item.icon}
                    {item.label}
                  </button>
                </div>
              );
            })}
          </div>
          <div
            id="nav-foot"
            className="hidden border-t p-4 text-[11px] leading-relaxed text-muted-foreground md:block"
          >
            {status.home ? `Home: ${status.home}` : "Local service only"}
          </div>
        </nav>

        <main id="page" className="min-w-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-[920px] sm:px-2 lg:px-5 lg:pt-4">
          <div className="px-4 pt-5 sm:px-6">
            <h1 id="page-title" className="text-2xl font-semibold tracking-tight">
              <span id="page-title-text">{meta.title}</span>
            </h1>
            <p id="page-desc" className="mt-1 max-w-3xl text-sm text-muted-foreground">
              {meta.desc}
            </p>
            <div className="mt-2 flex items-center gap-2 border-b pb-4 text-xs text-muted-foreground">
              <span id="page-tab-label" className="font-medium text-primary">
                {unlocked ? "Operations" : setup ? "Locked" : "First run"}
              </span>
              <span aria-hidden>·</span>
              <span>Local service only</span>
            </div>
          </div>

          <div className="p-4 sm:p-6">
            {backupReceipt && (view === "setup" || view === "overview") && (
              <section id="reset-receipt" role="status" className="mb-4 grid gap-2 rounded-lg border bg-card p-5">
                <h2 className="text-lg font-semibold">{freshVault ? "Personal vault ready" : "Reset complete"}</h2>
                <p className="break-all text-sm">Verified backup · <code>{backupReceipt}</code></p>
                {!freshVault && <p>The old vault is gone. Keep your backup password. Use the form below or run <code>ksp install</code> to create a fresh vault.</p>}
              </section>
            )}
            <div id="view-loading" hidden={ready} className="rounded-lg border bg-card p-5 text-sm text-muted-foreground">
              Checking the local vault state...
            </div>

            <div data-view-panel="overview" hidden={view !== "overview"} className="grid gap-4">
              <section className="rounded-lg border bg-card p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-semibold">Overview</h2>
                    <p className="mt-1 text-sm text-muted-foreground">
                      {summary.next}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Badge variant="outline" className={unlocked ? "text-primary" : "text-amber-500"}>
                      Vault {unlocked ? "unlocked" : "locked"}
                    </Badge>
                    <Badge variant="outline" className={sweepFresh ? "text-primary" : "text-amber-500"}>
                      Sweep {sweepFresh ? "fresh" : status.sweep_ran_at ? "stale" : "not armed"}
                    </Badge>
                  </div>
                </div>
                {setup && (
                  <div className="mt-4 grid gap-3 text-sm sm:grid-cols-3">
                    <div className="rounded-md border p-3">
                      <div className="text-xs text-muted-foreground">Secrets</div>
                      <div className="mt-1 text-xl font-semibold">{unlocked ? secrets.length : "—"}</div>
                    </div>
                    <div className="rounded-md border p-3">
                      <div className="text-xs text-muted-foreground">Agents</div>
                      <div className="mt-1 text-xl font-semibold">{unlocked ? agents.length : "—"}</div>
                    </div>
                    <div className="rounded-md border p-3">
                      <div className="text-xs text-muted-foreground">Tokens</div>
                      <div className="mt-1 text-xl font-semibold">{unlocked ? tokens.length : "—"}</div>
                    </div>
                  </div>
                )}
                <details className="mt-4 text-sm text-muted-foreground">
                  <summary className="cursor-pointer font-medium text-foreground">Technical details</summary>
                  <p className="mt-2">
                    Every action runs the local <code>ksp</code> binary with <code>--json</code>. The
                    password travels on an inherited descriptor, never in arguments or the environment.
                    Loopback only; no runtime CDN.
                  </p>
                </details>
              </section>

              <section
                id="unlock-card"
                data-testid="unlock-card"
                hidden={!setup || unlocked}
                className="rounded-lg border bg-card p-5"
              >
                <h2 className="text-lg font-semibold">Unlock this vault</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  The password is sent once to this local service and kept for the session. It is never
                  stored or sent anywhere else.
                </p>
                <div className="mt-4 flex flex-wrap items-end gap-3">
                  <label className="grid flex-1 gap-1 text-xs text-muted-foreground">
                    Vault password
                    <Input
                      id="unlock-pw"
                      data-testid="unlock-pw"
                      type="password"
                      autoComplete="current-password"
                      value={unlockPw}
                      onChange={(event) => setUnlockPw(event.target.value)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter") void runUnlock();
                      }}
                    />
                  </label>
                  <Button
                    id="unlock-go"
                    data-testid="unlock-go"
                    disabled={busy["unlock"] === true}
                    onClick={() => void runUnlock()}
                  >
                    Unlock vault
                  </Button>
                </div>
                <div className="mt-3">
                  <OutcomeBox id="unlock-out" outcome={outcomes["unlock-out"] ?? null} />
                </div>
              </section>

              <section
                id="status-card"
                data-testid="status-card"
                hidden={!setup}
                className="rounded-lg border bg-card p-5"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-semibold">Status</h2>
                    <p className="mt-1 text-sm text-muted-foreground">
                      What this machine's vault holds, who can open a share, and whether the sweep
                      schedule has run. Mirrors <code>ksp status</code>.
                    </p>
                  </div>
                  <Button
                    id="refresh-btn"
                    data-testid="refresh-btn"
                    variant="ghost"
                    size="sm"
                    disabled={busy["refresh"] === true}
                    aria-busy={busy["refresh"] === true}
                    onClick={() => {
                      setBusyKey("refresh", true);
                      void refresh().finally(() => setBusyKey("refresh", false));
                    }}
                  >
                    <RefreshCw /> Refresh
                  </Button>
                </div>
                <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-3">
                  <div className="rounded-md border p-3">
                    <dt className="text-xs text-muted-foreground">Home</dt>
                    <dd id="st-home" data-testid="st-home" className="mt-1 break-all font-mono text-xs">
                      {status.home ?? ""}
                    </dd>
                  </div>
                  <div className="rounded-md border p-3">
                    <dt className="text-xs text-muted-foreground">Vault ID</dt>
                    <dd id="st-vault" data-testid="st-vault" className="mt-1 break-all font-mono text-xs">
                      {status.vault_id ?? ""}
                    </dd>
                  </div>
                  <div className="rounded-md border p-3">
                    <dt className="text-xs text-muted-foreground">Mode</dt>
                    <dd id="st-mode" data-testid="st-mode" className="mt-1">
                      {status.mode ?? "personal"}
                    </dd>
                  </div>
                  <div className="rounded-md border p-3">
                    <dt className="text-xs text-muted-foreground">Secrets</dt>
                    <dd id="st-secrets" data-testid="st-secrets" className="mt-1">
                      {status.secrets === null || status.secrets === undefined
                        ? "locked (unlock to count)"
                        : String(status.secrets)}
                    </dd>
                  </div>
                  <div className="rounded-md border p-3">
                    <dt className="text-xs text-muted-foreground">Agents</dt>
                    <dd id="st-agents" data-testid="st-agents" className="mt-1 break-all">
                      {status.agents && status.agents.length ? status.agents.join(", ") : "none"}
                    </dd>
                  </div>
                  <div className="rounded-md border p-3">
                    <dt className="text-xs text-muted-foreground">Sweeper</dt>
                    <dd id="st-sweep" data-testid="st-sweep" className="mt-1">
                      {status.sweep_ran_at
                        ? `every ${status.sweep_interval_secs}s; last ran at ${status.sweep_ran_at}`
                        : "not armed"}
                    </dd>
                  </div>
                </dl>
                <div className="mt-3">
                  <OutcomeBox id="status-out" outcome={outcomes["status-out"] ?? null} />
                </div>
              </section>
            </div>

            <div data-view-panel="setup" hidden={view !== "setup"} className="grid gap-4">
              <section
                id="setup-card"
                data-testid="setup-card"
                hidden={!ready || setup}
                className="rounded-lg border bg-card p-5"
              >

                <h2 className="text-lg font-semibold">Set up this vault</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Create the vault, enrol the first agent and arm the first sweep. Mirrors{" "}
                  <code>ksp setup</code>.
                </p>
                <div className="mt-4 grid gap-3 rounded-md border border-primary/30 bg-primary/5 p-3 text-xs leading-relaxed">
                  <strong>Personal mode</strong> keeps secrets under this OS account. File permissions
                  separate an agent from nothing, because you and the agent are the same OS user; only
                  keys do. Protected mode is configured from the Keyspout app account with the CLI.
                </div>
                <div className="mt-4 grid gap-3 sm:grid-cols-2">
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Vault password
                    <Input
                      id="setup-pw"
                      data-testid="setup-pw"
                      type="password"
                      autoComplete="new-password"
                      value={setupPw}
                      onChange={(event) => setSetupPw(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Repeat password
                    <Input
                      id="setup-pw2"
                      data-testid="setup-pw2"
                      type="password"
                      autoComplete="new-password"
                      value={setupPw2}
                      onChange={(event) => setSetupPw2(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    First agent
                    <Input
                      id="setup-agent"
                      data-testid="setup-agent"
                      autoComplete="off"
                      value={setupAgent}
                      onChange={(event) => setSetupAgent(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Sweep interval (seconds)
                    <Input
                      id="setup-interval"
                      data-testid="setup-interval"
                      type="number"
                      min="1"
                      inputMode="numeric"
                      value={setupInterval}
                      onChange={(event) => setSetupInterval(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Vault mode
                    <select
                      id="setup-mode"
                      data-testid="setup-mode"
                      defaultValue="personal"
                      className="h-9 rounded-md border bg-input px-2 text-sm"
                    >
                      <option value="personal">Personal (this OS account)</option>
                      <option value="protected" disabled>
                        Protected (configure with CLI)
                      </option>
                    </select>
                  </label>
                </div>
                <label className="mt-4 flex items-center gap-2 text-sm">
                  <input
                    id="setup-scheduler"
                    data-testid="setup-scheduler"
                    type="checkbox"
                    checked={setupScheduler}
                    onChange={(event) => setSetupScheduler(event.target.checked)}
                  />
                  Install the system sweep job
                </label>
                <div className="mt-4 flex items-center gap-3">
                  <Button
                    id="setup-go"
                    data-testid="setup-go"
                    disabled={busy["setup"] === true}
                    onClick={() => void runSetup()}
                  >
                    {backupReceipt && !setup ? "Set up fresh vault" : "Set up vault"}
                  </Button>
                </div>
                <div className="mt-3">
                  <OutcomeBox id="setup-out" outcome={outcomes["setup-out"] ?? null} />
                </div>
              </section>

              <section
                id="setup-complete"
                data-testid="setup-complete"
                hidden={!setup}
                className="rounded-lg border bg-card p-5"
              >
                <h2 className="text-lg font-semibold">Vault is set up</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  A vault already exists in this home. Nothing here will overwrite it; use the CLI for
                  a second vault in another home.
                </p>
                <div className="mt-3 rounded-md border p-3 text-sm">
                  Run <code>ksp status</code> from a terminal for the full record, or use Overview here.
                </div>
              </section>
            </div>

            <div data-view-panel="secrets" hidden={view !== "secrets"} className="grid gap-4">
                <section id="store-secret-card" className="rounded-lg border bg-card p-5">
                  <h3 className="text-base font-semibold">Store a secret</h3>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Use 1 to 128 letters, digits, dots, hyphens or underscores.
                  </p>
                  <form className="mt-3 flex flex-wrap items-end gap-3" onSubmit={(event) => {
                    event.preventDefault();
                    if (!busy["set"]) void storeSecret();
                  }}>
                    <label className="grid min-w-40 flex-1 gap-1 text-xs text-muted-foreground">
                      Name
                      <Input
                        id="set-name"
                        data-testid="set-name"
                        placeholder="Name of your secret..."
                        autoComplete="off"
                        value={setName}
                        onChange={(event) => setSetName(event.target.value)}
                      />
                    </label>
                    <label className="grid min-w-40 flex-1 gap-1 text-xs text-muted-foreground">
                      Value
                      <Input
                        id="set-value"
                        data-testid="set-value"
                        type="password"
                        autoComplete="off"
                        value={setValue}
                        onChange={(event) => setSetValue(event.target.value)}
                      />
                    </label>
                    <Button
                      id="set-go"
                      data-testid="set-go"
                      disabled={busy["set"] === true}
                      type="submit"
                    >
                      Store secret
                    </Button>
                  </form>
                  <div className="mt-3">
                    <OutcomeBox id="secrets-out" outcome={outcomes["secrets-out"] ?? null} />
                  </div>
                </section>
              <section id="secrets-card" data-testid="secrets-card" className="rounded-lg border bg-card p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-semibold">Vault secrets ({secrets.length})</h2>
                    <p className="mt-1 text-sm text-muted-foreground">
                      Reveal one value at a time. Press Escape to hide it.
                    </p>
                  </div>
                  <Input
                    aria-label="Filter secrets"
                    placeholder="Filter secrets"
                    value={secretFilter}
                    onChange={(event) => { hideReveal(); setSecretFilter(event.target.value); }}
                    className="max-w-xs"
                  />
                </div>

                <div className="mt-4 overflow-x-auto rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead>Version</TableHead>
                        <TableHead>Versions</TableHead>
                        <TableHead>Updated</TableHead>
                        <TableHead>Source</TableHead>
                        <TableHead>Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredSecrets.map((secret) => (
                        <TableRow key={secret.name}>
                          <TableCell className="font-mono font-medium">{secret.name}</TableCell>
                          <TableCell>
                            <Badge variant="outline">v{secret.latest_version}</Badge>
                          </TableCell>
                          <TableCell>{secret.versions}</TableCell>
                          <TableCell>{fmtTime(secret.created_at)}</TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            {secret.source ?? ""}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap gap-1">
                              {revealed?.name !== secret.name && <Button
                                className="border-muted-foreground/60 bg-secondary"
                                data-testid={`reveal-${secret.name}`}
                                size="sm"
                                variant="outline"
                                onClick={() => void revealSecret(secret.name)}
                              >
                                <Eye aria-hidden /> Reveal
                              </Button>}
                              {revealed?.name === secret.name && (<div
                  id="reveal"
                  data-testid="reveal"
                  hidden={revealed === null}
                  className="grid min-w-0 max-w-full gap-2 rounded-md border border-primary/40 bg-primary/5 p-3"
                >
                  <div className="flex items-center justify-between gap-3">
                    <span id="reveal-name" className="font-mono text-xs text-muted-foreground">
                      {revealed?.name ?? ""}
                    </span>
                    <Button
                      className="border-muted-foreground/60 bg-secondary"
                      id="reveal-hide"
                      data-testid="reveal-hide"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        hideReveal();
                        focusReveal(revealed.name);
                      }}
                    >
                      <EyeOff aria-hidden /> Hide value
                    </Button>
                  </div>
                  <pre id="reveal-value" className="whitespace-pre-wrap break-all font-mono text-sm">
                    {revealed?.value ?? ""}
                  </pre>
                </div>)}
                              <Button
                                data-testid={`remove-${secret.name}`}
                                size="sm"
                                variant="destructive"
                                onClick={() => void removeSecret(secret.name)}
                              >
                                Remove
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                {secrets.length === 0 && (
                  <div id="secrets-empty" data-testid="secrets-empty" className="mt-4 rounded-md border p-5 text-center text-sm text-muted-foreground">
                    <strong className="block text-foreground">No secrets yet</strong>
                    Import a .env file or store a value above. Re-importing stores only what changed.
                  </div>
                )}
                {secrets.length > 0 && filteredSecrets.length === 0 && (
                  <div className="mt-4 rounded-md border p-4 text-center text-sm text-muted-foreground">
                    No secret matches “{secretFilter}”.
                  </div>
                )}
                <div className="mt-2 flex justify-between text-xs text-muted-foreground">
                  <span id="secrets-count" data-testid="secrets-count">
                    {secrets.length} secret(s)
                  </span>
                  <span>Only the selected value appears here.</span>
                </div>

              </section>
            </div>

            <div data-view-panel="import" hidden={view !== "import"} className="grid gap-4">
              <section id="import-card" data-testid="import-card" className="rounded-lg border bg-card p-5">

                <ol aria-label="File import progress" className="mb-5 flex flex-wrap items-center gap-4 text-sm">
                  {["Choose source", "Review names", "Result"].map((title, index) => (
                    <li key={title} aria-current={index === importStep ? "step" : undefined}
                      className={index <= importStep ? "flex items-center gap-2 font-semibold text-primary" : "flex items-center gap-2 text-muted-foreground"}>
                      <span className="grid size-6 place-items-center rounded-full border border-current text-xs">
                        {index < importStep ? <Check className="size-4" /> : index + 1}
                      </span>
                      {title}
                      {index < 2 && <span aria-hidden className="ml-1 hidden h-px w-12 bg-border sm:block" />}
                    </li>
                  ))}
                </ol>
                {importStep === 0 && <>
                  <div
                    className="rounded-lg border border-dashed p-4 text-sm"
                    onDragOver={(event) => event.preventDefault()}
                    onDrop={(event) => {
                      event.preventDefault();
                      const file = event.dataTransfer.files[0];
                      if (file && !importBusy) void previewImportFile(file);
                    }}
                  >
                    <label htmlFor="import-file" className="block cursor-pointer font-medium">Choose a .env file</label>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Drop a file here or use the file picker. Only secret names appear in the review.
                    </p>
                    <input
                      id="import-file"
                      data-testid="import-file"
                      type="file"
                      disabled={importBusy}
                      accept=".env,text/plain"
                      className="mt-3 block text-xs"
                      onChange={(event) => {
                        const file = event.target.files?.[0];
                        if (file && !importBusy) void previewImportFile(file);
                      }}
                    />
                  </div>
                <div className="mt-4 flex flex-wrap items-end gap-3">
                  <label className="grid flex-1 gap-1 text-xs text-muted-foreground">
                    Or enter a path on the computer running Keyspout
                    <Input
                      id="import-path"
                      data-testid="import-path"
                      placeholder="./path/to/.env"
                      autoComplete="off"
                      disabled={importBusy}
                      value={importPath}
                      onChange={(event) => { clearPreview(); setImportPath(event.target.value); }}
                    />
                  </label>
                  <Button
                    id="import-preview-go"
                    data-testid="import-preview-go"
                    variant="outline"
                    disabled={!importPath.trim() || importBusy}
                    onClick={() => void previewImportPath()}
                  >
                    Preview path
                  </Button>
                </div>

                  {busy["preview"] && <p role="status">Reading secret names…</p>}
                </>}
                {preview && (
                  <div id="import-preview" data-testid="import-preview" className="grid gap-4 rounded-lg border p-4">
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                      <div className="flex min-w-0 flex-1 items-center gap-3">
                        <FileKey className="size-9 shrink-0 rounded-md bg-primary/10 p-2 text-primary" />
                        <div className="min-w-0">
                          <h3 className="break-all text-lg font-semibold">{previewSourceName.split("/").pop()}</h3>
                          {previewSourceName.includes("/") && <p className="break-all text-xs text-muted-foreground">{previewSourceName.slice(0, previewSourceName.lastIndexOf("/") + 1)}</p>}
                          <p className="text-xs text-muted-foreground">{preview.source.startsWith("upload:") ? "File upload" : "Local path"} · Names only</p>
                        </div>
                      </div>
                      <Button size="sm" variant="outline" disabled={importBusy} onClick={resetImport}>
                        <ArrowLeft /> Change source
                      </Button>
                    </div>
                    {preview.names.length ? <>
                      <p className="text-sm"><strong>{preview.names.length} {preview.names.length === 1 ? "secret" : "secrets"}</strong>
                        {namesAvailable && <> · {newNames} new · {preview.names.length - newNames} already in your vault</>}
                      </p>
                      {!namesAvailable && <p role="alert">Could not compare vault names. <Button variant="outline" onClick={() => void refresh()}>Retry</Button></p>}
                      <div className="max-h-64 overflow-auto rounded-md border">
                        <Table>
                          <TableHeader><TableRow><TableHead>Secret name</TableHead>{namesAvailable && <TableHead>In your vault</TableHead>}</TableRow></TableHeader>
                          <TableBody>{preview.names.map(name => (
                            <TableRow key={name}>
                              <TableCell className="break-all font-mono">{name}</TableCell>
                              {namesAvailable && <TableCell><Badge variant="outline" className={storedNames.has(name) ? "" : "text-primary"}>
                                {storedNames.has(name) ? "Existing" : "New"}
                              </Badge></TableCell>}
                            </TableRow>
                          ))}</TableBody>
                        </Table>
                      </div>
                      <p className="flex gap-2 text-sm text-muted-foreground"><ShieldCheck className="size-5 shrink-0 text-primary" />Existing secrets get a new version only if their value changes.</p>
                      <div className="flex justify-end gap-3 border-t pt-4">
                        <Button variant="outline" disabled={importBusy} onClick={resetImport}>Cancel</Button>
                        <Button id={preview.text ? "import-stdin-go" : "import-go"}
                          data-testid={preview.text ? "import-stdin-go" : "import-go"}
                          disabled={importBusy} onClick={() => void (preview.text ? commitPreview() : runImportPath())}>
                          {importBusy ? "Importing…" : `Import ${preview.names.length} ${preview.names.length === 1 ? "secret" : "secrets"}`} <ArrowRight />
                        </Button>
                      </div>
                    </> : <p>No names found. Choose another file or check it with <code>ksp import --preview --stdin</code>.</p>}
                  </div>
                )}
                {importStep === 2 && (
                  <div role="status" className="grid justify-items-start gap-3">
                    <h3 className="font-semibold">Import complete</h3>
                    <p>{importResult}</p>
                    <div className="flex gap-2">
                      <Button onClick={() => goTo("secrets")}>View secrets <ArrowRight /></Button>
                      <Button variant="outline" id="import-again" onClick={resetImport}>Import another file</Button>
                    </div>
                  </div>
                )}
                {view === "import" && importStep === 0 && <BitwardenImport busy={importBusy}
                  prepare={resetImport} submit={runImportBitwarden} viewSecrets={() => goTo("secrets")} />}
                <div className="mt-3">
                  {outcomes["import-partial"] && <p role="alert">{outcomes["import-partial"].body}</p>}
                  {importStep === 2 ? (
                    <details>
                      <summary className="cursor-pointer text-sm text-muted-foreground">Import details</summary>
                      <OutcomeBox id="import-out" outcome={outcomes["import-out"] ?? null} />
                    </details>
                  ) : <OutcomeBox id="import-out" outcome={outcomes["import-out"] ?? null} />}
                </div>
              </section>
            </div>

            <div data-view-panel="agents" hidden={view !== "agents"} className="grid gap-4">
              <section id="agents-card" data-testid="agents-card" className="rounded-lg border bg-card p-5">
                <h2 data-testid="screen-agents-header" className="text-lg font-semibold">
                  Agents
                </h2>
                <p data-testid="screen-agents-description" className="mt-1 text-sm text-muted-foreground">
                  A share is sealed to one agent's public key, so only that agent can open the token.
                  Private keys never appear here. On a Personal vault you and the agent run as the same
                  OS user: keys, not file permissions, separate them. Removing an agent stops future
                  shares; existing token copies keep working until they expire.
                </p>
                <div className="mt-4 overflow-x-auto rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead>Public key</TableHead>
                        <TableHead>Created</TableHead>
                        <TableHead>Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {agents.map((agent) => (
                        <TableRow key={agent.name}>
                          <TableCell className="font-mono font-medium">{agent.name}</TableCell>
                          <TableCell className="break-all font-mono text-xs">{agent.public}</TableCell>
                          <TableCell>{fmtTime(agent.created_at)}</TableCell>
                          <TableCell>
                            <Button
                              data-testid={`agent-remove-${agent.name}`}
                              size="sm"
                              variant="destructive"
                              onClick={() => void removeAgent(agent.name)}
                            >
                              Remove
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                {agents.length === 0 && (
                  <div id="agents-empty" data-testid="agents-empty" className="mt-4 rounded-md border p-5 text-center text-sm text-muted-foreground">
                    <strong className="block text-foreground">No agents yet</strong>
                    Add one with <code>ksp agent add &lt;name&gt;</code>, or use the form below.
                  </div>
                )}
                <div className="mt-4 flex flex-wrap items-end gap-3">
                  <label className="grid flex-1 gap-1 text-xs text-muted-foreground">
                    New agent name
                    <Input
                      id="agent-name"
                      data-testid="agent-name"
                      placeholder="cursor"
                      autoComplete="off"
                      value={agentName}
                      onChange={(event) => setAgentName(event.target.value)}
                    />
                  </label>
                  <Button
                    id="agent-go"
                    data-testid="agent-go"
                    disabled={busy["agent"] === true}
                    onClick={() => void addAgent()}
                  >
                    Add agent
                  </Button>
                </div>
                <div className="mt-3">
                  <OutcomeBox id="agents-out" outcome={outcomes["agents-out"] ?? null} />
                </div>
              </section>
            </div>

            <div data-view-panel="shares" hidden={view !== "shares"} className="grid gap-4">
              <section id="share-card" data-testid="share-card" className="rounded-lg border bg-card p-5">
                <h2 className="text-lg font-semibold">Share with an agent</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Writes a token file sealed to the agent's key. It opens only for that agent, before
                  its expiry, for the uses you allow. Mirrors{" "}
                  <code>ksp share NAME --with AGENT --for 1h</code>.
                </p>
                <datalist id="secret-names">
                  {secrets.map((secret) => (
                    <option key={secret.name} value={secret.name} />
                  ))}
                </datalist>
                <datalist id="agent-names">
                  {agents.map((agent) => (
                    <option key={agent.name} value={agent.name} />
                  ))}
                </datalist>
                <div className="mt-4 grid gap-3 sm:grid-cols-2">
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Secret
                    <Input
                      id="share-name"
                      data-testid="share-name"
                      list="secret-names"
                      placeholder="DATABASE_URL"
                      autoComplete="off"
                      value={shareName}
                      onChange={(event) => setShareName(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Agent
                    <Input
                      id="share-agent"
                      data-testid="share-agent"
                      list="agent-names"
                      placeholder="cursor"
                      autoComplete="off"
                      value={shareAgent}
                      onChange={(event) => setShareAgent(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    For
                    <Input
                      id="share-duration"
                      data-testid="share-duration"
                      placeholder="30m, 1h, 2d"
                      autoComplete="off"
                      value={shareDuration}
                      onChange={(event) => setShareDuration(event.target.value)}
                    />
                    <span className="flex gap-1">
                      {["30m", "1h", "2d"].map((preset) => (
                        <button
                          key={preset}
                          type="button"
                          className="rounded border px-2 py-0.5 text-[11px] text-muted-foreground hover:bg-accent"
                          onClick={() => setShareDuration(preset)}
                        >
                          {preset}
                        </button>
                      ))}
                    </span>
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Uses
                    <Input
                      id="share-uses"
                      data-testid="share-uses"
                      type="number"
                      min="1"
                      inputMode="numeric"
                      value={shareUses}
                      onChange={(event) => setShareUses(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground sm:col-span-2">
                    Output path (optional)
                    <Input
                      id="share-out-path"
                      data-testid="share-out-path"
                      placeholder="default in the store"
                      autoComplete="off"
                      value={shareOutPath}
                      onChange={(event) => setShareOutPath(event.target.value)}
                    />
                  </label>
                </div>
                {(secrets.length > 0 || agents.length > 0) && (
                  <details className="mt-3 text-xs text-muted-foreground">
                    <summary className="cursor-pointer font-medium text-foreground">
                      Pick from your vault
                    </summary>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {secrets.map((secret) => (
                        <button
                          key={secret.name}
                          type="button"
                          className="rounded border px-2 py-1 font-mono hover:bg-accent"
                          onClick={() => setShareName(secret.name)}
                        >
                          {secret.name}
                        </button>
                      ))}
                      {agents.map((agent) => (
                        <button
                          key={agent.name}
                          type="button"
                          className="rounded border px-2 py-1 font-mono hover:bg-accent"
                          onClick={() => setShareAgent(agent.name)}
                        >
                          {agent.name}
                        </button>
                      ))}
                    </div>
                  </details>
                )}
                <div className="mt-4 flex flex-wrap items-center gap-3">
                  <Button
                    id="share-go"
                    data-testid="share-go"
                    disabled={busy["share"] === true}
                    onClick={() => void createShare()}
                  >
                    Share secret
                  </Button>
                </div>
                <div className="mt-3">
                  {outcomes["share-out"]?.ok ? (
                    <details>
                      <summary className="cursor-pointer text-sm text-muted-foreground">Share details</summary>
                      <OutcomeBox id="share-out" outcome={outcomes["share-out"]} />
                    </details>
                  ) : <OutcomeBox id="share-out" outcome={outcomes["share-out"] ?? null} />}
                </div>
                <p
                  id="share-next"
                  data-testid="share-next"
                  hidden={!lastToken}
                  className="mt-3 rounded-md border border-primary/30 bg-primary/5 p-3 text-xs"
                >
                  {lastToken ? `The agent runs: ksp run --token ${lastToken} -- <your command>` : ""}
                </p>
              </section>

              <section id="token-list-card" className="rounded-lg border bg-card p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-semibold">Shared tokens</h2>
                    <p className="mt-1 text-sm text-muted-foreground">
                      {tokens.filter(row => row.status === "active").length} active · {tokens.length} total.
                      {tokens.some(row => row.status === "expired") && " Token expired. Create a new share to grant access."}
                    </p>
                  </div>
                  <Button variant="outline" disabled={busy["revoke"]} onClick={() => void reloadTokens()}>
                    <RefreshCw /> Refresh tokens
                  </Button>
                </div>
                {removedToken && <p role="status" className="mt-3 break-all text-sm">Local token removed. Create another with <code>ksp share {removedToken} --with AGENT</code>.</p>}
                {pendingRevoke && (
                  <div id="revoke-review" role="alertdialog" aria-labelledby="revoke-title" className="my-4 grid gap-3 rounded-lg border border-amber-500 p-4">
                    <h3 id="revoke-title" className="font-semibold">Revoke {pendingRevoke.name} for {pendingRevoke.agent ?? "unknown agent"}?</h3>
                    <code className="break-all text-xs">{pendingRevoke.path}</code>
                    <p className="text-sm">Deletion is best effort. Copies can still work until expiry.</p>
                    <div className="flex justify-end gap-3">
                      <Button id="revoke-cancel" variant="outline" onClick={() => setPendingRevoke(null)}>Cancel</Button>
                      <Button id="revoke-confirm" variant="destructive" disabled={busy["revoke"] || staleTokens}
                        onClick={() => void revokeToken(pendingRevoke.path, pendingRevoke.ephemeral)}>Revoke token</Button>
                    </div>
                  </div>
                )}
                {staleTokens && <p role="alert">Token status may be out of date. <Button variant="outline" onClick={() => void reloadTokens()}>Retry</Button></p>}
                <div className="mt-4 overflow-x-auto rounded-md border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead>Agent</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Uses left</TableHead>
                        <TableHead>Expires</TableHead>
                        <TableHead>Path</TableHead>
                        <TableHead>Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {tokens.map((token) => (
                        <TableRow key={token.path} data-status={token.status}>
                          <TableCell className="font-mono">{token.name ?? "(invalid)"}</TableCell>
                          <TableCell>{token.agent ?? "(unknown)"}</TableCell>
                          <TableCell>
                            <Badge
                              variant="outline"
                              className={
                                token.status === "active"
                                  ? "text-primary"
                                  : token.status === "invalid" || token.status === "expired"
                                    ? "text-destructive"
                                    : "text-amber-500"
                              }
                            >
                              {token.status ?? "invalid"}
                            </Badge>
                          </TableCell>
                          <TableCell>{token.remaining_uses ?? 0} {token.remaining_uses === 1 ? "use" : "uses"} left</TableCell>
                          <TableCell>
                            <span className="flex items-center gap-1"><Clock3 className="size-4" />{fmtTime(token.expires_at)}</span>
                            {token.status === "active" && token.expires_at && (
                              <small className="text-muted-foreground">Expires in {Math.max(1, Math.ceil((token.expires_at * 1000 - Date.now()) / 60000))} min</small>
                            )}
                          </TableCell>
                          <TableCell className="max-w-36 break-all font-mono text-[11px]">
                            <details>
                              <summary className="cursor-pointer">{token.path.split("/").pop()}</summary>
                              {token.path}
                            </details>
                          </TableCell>
                          <TableCell>
                            <div className="grid grid-cols-2 gap-2">
                              <Button
                                size="sm"
                                variant="outline"
                                aria-expanded={tokenDetail?.path === token.path}
                                disabled={busy["inspect"] === true}
                                onClick={() => void inspectToken(token.path)}
                              >
                                Inspect
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={staleTokens || token.status !== "active"}
                                onClick={() => {
                                  setRunToken(token.path);
                                  setRunAgent(token.agent ?? "");
                                  setRunCommand("true");
                                  goTo("run");
                                }}
                              >
                                Run
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={staleTokens || token.status !== "active"}
                                onClick={() => {
                                  void navigator.clipboard?.writeText(
                                    `ksp run --token ${token.path} -- <command>`,
                                  );
                                }}
                              >
                                Copy command
                              </Button>
                              <Button size="sm" variant="outline" className="border-destructive/60 text-destructive"
                                disabled={staleTokens || busy["revoke"] || token.status !== "active"}
                                onClick={() => void revokeToken(token.path)}>
                                <Ban /> Revoke
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                {tokens.length === 0 && (
                  <p className="mt-3 text-sm text-muted-foreground">No tokens in the store. Choose a secret and an agent above to create a share.</p>
                )}
                {(tokenDetail || tokenDetailError) && (
                  <div id="token-detail" className="mt-3 rounded-md border p-3 text-xs">
                    {tokenDetailError ? (
                      <span className="text-destructive">{tokenDetailError}</span>
                    ) : (
                      <dl className="grid gap-1 sm:grid-cols-[140px_1fr]">
                        <dt>Inspect command</dt>
                        <dd className="break-all font-mono">ksp token inspect {tokenDetail?.path.split("/").pop()?.replace(/\.ksp$/, "")}</dd>
                        <dt className="text-muted-foreground">Path</dt>
                        <dd className="break-all font-mono">{tokenDetail?.path}</dd>
                        <dt className="text-muted-foreground">Name</dt>
                        <dd className="font-mono">{tokenDetail?.name}</dd>
                        <dt className="text-muted-foreground">Agent</dt>
                        <dd>{tokenDetail?.agent ?? "(unknown)"}</dd>
                        <dt className="text-muted-foreground">Status</dt>
                        <dd>{tokenDetail?.status}</dd>
                        <dt className="text-muted-foreground">Uses left</dt>
                        <dd>
                          {tokenDetail?.remaining_uses} of {tokenDetail?.uses}
                        </dd>
                        <dt className="text-muted-foreground">Expires</dt>
                        <dd>{fmtTime(tokenDetail?.expires_at)}</dd>
                      </dl>
                    )}
                  </div>
                )}
              </section>

              <section id="revoke-card" data-testid="revoke-card" className="rounded-lg border bg-card p-5">
                <h2 className="text-lg font-semibold">Revoke a share</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Removes the token file. Best effort: a copy already taken keeps working until its
                  expiry. Mirrors <code>ksp revoke &lt;token&gt;</code>.
                </p>
                <div className="mt-4 flex flex-wrap items-end gap-3">
                  <label className="grid flex-1 gap-1 text-xs text-muted-foreground">
                    Token path
                    <Input
                      id="revoke-path"
                      data-testid="revoke-path"
                      placeholder="path printed by share"
                      autoComplete="off"
                      value={revokePath}
                      onChange={(event) => setRevokePath(event.target.value)}
                    />
                  </label>
                  <Button
                    id="revoke-go"
                    data-testid="revoke-go"
                    variant="destructive"
                    disabled={busy["revoke"] === true}
                    onClick={() => void revokeToken()}
                  >
                    Revoke token
                  </Button>
                </div>
                <div className="mt-3">
                  <OutcomeBox id="revoke-out" outcome={outcomes["revoke-out"] ?? null} />
                </div>
              </section>
            </div>

            <div data-view-panel="run" hidden={view !== "run"} className="grid gap-4">
              <section id="run-card" data-testid="run-card" className="rounded-lg border bg-card p-5">
                <h2 className="text-lg font-semibold">Run with a token</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Opens a token as its agent, spends one use, and runs a command with the secret in its
                  environment. Mirrors <code>ksp run --token PATH -- COMMAND</code>.
                </p>
                <div className="mt-4 rounded-md border border-amber-500/40 bg-muted p-3 text-xs leading-relaxed">
                  The command runs directly, with no shell. Arguments are split on spaces and single or
                  double quotes keep a group together. Pipes, redirection and variable expansion do not
                  work here. A command that prints its own environment will print the secret into the
                  output panel; that is the child's choice, not a log entry.
                </div>
                <div className="mt-4 grid gap-3 sm:grid-cols-2">
                  <label className="grid gap-1 text-xs text-muted-foreground sm:col-span-2">
                    Token path
                    <Input
                      id="run-token"
                      data-testid="run-token"
                      placeholder="path printed by share"
                      autoComplete="off"
                      value={runToken}
                      onChange={(event) => setRunToken(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Agent (optional)
                    <Input
                      id="run-agent"
                      data-testid="run-agent"
                      list="agent-names"
                      placeholder="match the token recipient"
                      autoComplete="off"
                      value={runAgent}
                      onChange={(event) => setRunAgent(event.target.value)}
                    />
                  </label>
                  <label className="grid gap-1 text-xs text-muted-foreground sm:col-span-2">
                    Command and arguments
                    <textarea
                      id="run-command"
                      data-testid="run-command"
                      placeholder="env"
                      value={runCommand}
                      onChange={(event) => setRunCommand(event.target.value)}
                      className="min-h-20 rounded-md border bg-input px-2.5 py-1.5 font-mono text-sm"
                    />
                  </label>
                </div>
                <div className="mt-4 flex flex-wrap items-center gap-3">
                  <Button
                    id="run-go"
                    data-testid="run-go"
                    disabled={busy["run"] === true}
                    onClick={() => void runTokenCommand()}
                  >
                    Run command
                  </Button>
                  <span className="text-xs text-muted-foreground">
                    The output shows what the command writes to stdout and stderr.
                  </span>
                </div>
                <div className="mt-3">
                  <OutcomeBox id="run-out" outcome={outcomes["run-out"] ?? null} />
                </div>
              </section>
            </div>

            <div data-view-panel="sweep" hidden={view !== "sweep"} className="grid gap-4">
              <section id="sweep-card" data-testid="sweep-card" className="rounded-lg border bg-card p-5">
                <h2 data-testid="screen-maintenance-sweep-header" className="text-lg font-semibold">
                  Sweep proof
                </h2>
                <p data-testid="screen-maintenance-proof" className="mt-1 text-sm text-muted-foreground">
                  {status.sweep_ran_at
                    ? `Proof fresh: interval ${status.sweep_interval_secs}s, last ran at ${status.sweep_ran_at}.`
                    : `Proof: not armed; interval ${status.sweep_interval_secs ?? 3600}s.`}
                </p>
                <p className="mt-2 text-sm text-muted-foreground">
                  Removes expired tokens from the store's shares directory and writes the proof that
                  admits a share. A share is refused when no fresh proof exists. Mirrors{" "}
                  <code>ksp sweep</code>.
                </p>
                <div className="mt-4 flex flex-wrap items-center gap-3">
                  <Button
                    id="sweep-go"
                    data-testid="sweep-go"
                    disabled={busy["sweep"] === true}
                    onClick={() => void runSweep()}
                  >
                    Run sweep now
                  </Button>
                  <span className="text-xs text-muted-foreground">
                    {status.sweep_ran_at
                      ? `Last ran ${fmtTime(status.sweep_ran_at)}`
                      : "No sweep proof yet"}
                  </span>
                </div>
                <div className="mt-3">
                  <OutcomeBox id="sweep-out" outcome={outcomes["sweep-out"] ?? null} />
                </div>
              </section>

              <section className="rounded-lg border bg-card p-5">
                <h2 className="text-lg font-semibold">Reset this vault</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Backs up and verifies the vault first, then deletes it. The backup stays under the
                  backups directory. Set up the vault again afterwards for a fresh vault. Type{" "}
                  <code>reset</code> to confirm.
                </p>
                <div className="mt-4 flex flex-wrap items-end gap-3">
                  <label className="grid flex-1 gap-1 text-xs text-muted-foreground">
                    Type reset
                    <Input
                      id="reset-confirm"
                      data-testid="reset-confirm"
                      placeholder="reset"
                      autoComplete="off"
                      value={resetConfirm}
                      onChange={(event) => setResetConfirm(event.target.value)}
                    />
                  </label>
                  <Button
                    id="reset-go"
                    data-testid="reset-go"
                    variant="destructive"
                    disabled={busy["reset"] === true}
                    onClick={() => void resetVault()}
                  >
                    Back up and reset
                  </Button>
                </div>
                <div className="mt-3">
                  <OutcomeBox id="reset-out" outcome={outcomes["reset-out"] ?? null} />
                </div>
              </section>

              <section
                data-testid="screen-maintenance-limits-header"
                className="rounded-lg border bg-card p-5"
              >
                <h2 className="text-lg font-semibold">Security limits</h2>
                <ul className="mt-3 space-y-2 text-sm text-muted-foreground">
                  <li data-testid="screen-maintenance-limit-deletion">
                    Deletion and revocation are best effort, never an erasure guarantee.
                  </li>
                  <li data-testid="screen-maintenance-limit-uid">
                    Same-UID agents are not isolated from one another by file permissions.
                  </li>
                  <li data-testid="screen-maintenance-limit-attendance">
                    Protected approval requires attendance; a copied token keeps working until expiry.
                  </li>
                </ul>
              </section>
            </div>

            <div data-view-panel="team" hidden={view !== "team"} className="grid gap-4">
              <section id="team-card" data-testid="team-card" className="rounded-lg border bg-card p-5">
                <h2 className="text-lg font-semibold">Team</h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  Team verbs are not in this release. The command refuses with the reason from the CLI;
                  this panel calls it through the same seam rather than pretending a team exists.
                </p>
                <div className="mt-4 flex flex-wrap items-end gap-3">
                  <label className="grid gap-1 text-xs text-muted-foreground">
                    Team operation
                    <select
                      id="team-op"
                      data-testid="team-op"
                      value={teamOp}
                      onChange={(event) => {
                        setTeamOp(event.target.value);
                        if (event.target.value === "list") setTeamName("");
                      }}
                      className="h-9 rounded-md border bg-input px-2 text-sm"
                    >
                      <option value="list">list</option>
                      <option value="join">join</option>
                      <option value="members">members</option>
                      <option value="leave">leave</option>
                    </select>
                  </label>
                  <label
                    id="team-name-field"
                    hidden={teamOp === "list"}
                    className="grid gap-1 text-xs text-muted-foreground"
                  >
                    Team name
                    <Input
                      id="team-name"
                      data-testid="team-name"
                      placeholder="acme"
                      autoComplete="off"
                      value={teamName}
                      onChange={(event) => setTeamName(event.target.value)}
                    />
                  </label>
                  <Button
                    id="team-go"
                    data-testid="team-go"
                    variant="outline"
                    disabled={busy["team"] === true}
                    onClick={() => void runTeam()}
                  >
                    Run team command
                  </Button>
                </div>
                <div className="mt-3">
                  <OutcomeBox id="team-out" outcome={outcomes["team-out"] ?? null} />
                </div>
              </section>
            </div>
          </div>
          </div>
        </main>
      </div>
    </div>
  );
}
