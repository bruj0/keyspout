import { useEffect, useMemo, useRef, useState, type ReactElement } from "react";
import {
  Boxes,
  CheckCircle2,
  ClipboardList,
  Inbox,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  Play,
  RefreshCw,
  Search,
  Settings,
  ShieldCheck,
  UsersRound,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ApiError, desktop, api, asArray, errorMessage, fmtTime, invoke, splitCommand, type Answer } from "./api";

type View = "overview" | "agents" | "requests" | "run" | "settings";

interface Enrollment {
  name: string;
  recipient_key_id?: string;
  recipient_fingerprint?: string;
  request_key_id?: string;
  request_fingerprint?: string;
  created_at?: number;
}

interface OperatorStatus {
  mode?: string;
  role?: string;
  account?: string;
  operator_account?: string;
  keyspout_account?: string;
  vault_id?: string;
  binding_version?: number;
  home?: string;
  trusted_binary?: string;
  installed_bin?: string;
  config?: string;
  configured?: boolean;
  next?: string;
}

interface AgentRow {
  name: string;
  state: string;
  approved: boolean;
  enrollment_request: boolean;
  created_at?: number;
  recipient_key_id?: string;
  recipient_fingerprint?: string;
  request_key_id?: string;
  request_fingerprint?: string;
}

interface RequestRow {
  request_id: string;
  agent: string;
  secret_name: string;
  status: string;
  created_at?: number;
  expires_at?: number;
  uses?: number;
  request_digest?: string;
  recipient_key_id?: string;
  recipient_fingerprint?: string;
  request_key_id?: string;
  request_fingerprint?: string;
  fetched: boolean;
  token: string | null;
  decided_at?: number | null;
  share_ref?: string | null;
  reference?: string | null;
  next?: string;
}

function RequestDetails({ selected }: { selected: RequestRow }) {
  return (
    <dl className="grid gap-3 text-sm sm:grid-cols-2">
      <div className="rounded-md border p-2">
        <dt className="text-xs text-muted-foreground">Secret</dt>
        <dd className="font-mono">{selected.secret_name}</dd>
      </div>
      <div className="rounded-md border p-2">
        <dt className="text-xs text-muted-foreground">Agent</dt>
        <dd className="font-mono">{selected.agent}</dd>
      </div>
      <div className="rounded-md border p-2">
        <dt className="text-xs text-muted-foreground">State</dt>
        <dd>
          <Badge variant="outline" className={stateBadgeClass(selected.status)}>
            {selected.fetched && selected.token ? "Fetched" : selected.status}
          </Badge>
        </dd>
      </div>
      <div className="rounded-md border p-2">
        <dt className="text-xs text-muted-foreground">Request id</dt>
        <dd className="break-all font-mono text-xs">{selected.request_id}</dd>
      </div>
      <div className="rounded-md border p-2">
        <dt className="text-xs text-muted-foreground">Expires</dt>
        <dd>{fmtTime(selected.expires_at)}</dd>
      </div>
      <div className="rounded-md border p-2">
        <dt className="text-xs text-muted-foreground">Uses</dt>
        <dd>{selected.uses ?? "-"}</dd>
      </div>
      <div className="rounded-md border p-2 sm:col-span-2">
        <dt className="text-xs text-muted-foreground">Request digest</dt>
        <dd className="break-all font-mono text-xs">{selected.request_digest ?? "-"}</dd>
      </div>
      {selected.status === "approved" && (
        <>
          <div className="rounded-md border p-2">
            <dt className="text-xs text-muted-foreground">Share reference</dt>
            <dd className="break-all font-mono text-xs">{selected.share_ref ?? "-"}</dd>
          </div>
          <div className="rounded-md border p-2">
            <dt className="text-xs text-muted-foreground">Decided at</dt>
            <dd>{fmtTime(selected.decided_at)}</dd>
          </div>
          <div className="rounded-md border p-2 sm:col-span-2">
            <dt className="text-xs text-muted-foreground">Fetched token</dt>
            <dd className="break-all font-mono text-xs">{selected.token ?? "not fetched yet"}</dd>
          </div>
        </>
      )}
    </dl>
  );
}

interface OutcomeState {
  ok: boolean;
  head: string;
  body: string;
}

const VIEW_META: Record<View, { title: string; desc: string }> = {
  overview: { title: "Overview", desc: "Account role, public catalog, enrollment state and the next handoff." },
  agents: { title: "Agents", desc: "Enroll local agents and inspect public fingerprints and enrollment state." },
  requests: { title: "Requests", desc: "Request access, check decisions and fetch approved tokens." },
  run: { title: "Run", desc: "Run a command as this Operator using an approved secret." },
  settings: { title: "Settings", desc: "Install and account status and local UI preferences." },
};

const NAV: { id: View; label: string; icon: ReactElement }[] = [
  { id: "overview", label: "Overview", icon: <LayoutDashboard className="size-4" /> },
  { id: "agents", label: "Agents", icon: <UsersRound className="size-4" /> },
  { id: "requests", label: "Requests", icon: <Inbox className="size-4" /> },
  { id: "run", label: "Run", icon: <Play className="size-4" /> },
  { id: "settings", label: "Settings", icon: <Settings className="size-4" /> },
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
          {outcome.ok ? <details><summary>Technical details</summary><pre>{outcome.body}</pre></details> : <p>{outcome.body}</p>}
        </>
      )}
    </div>
  );
}

function stateBadgeClass(state: string): string {
  if (state === "approved") return "text-primary";
  if (state === "pending" || state === "ready") return "text-amber-500";
  if (state === "denied" || state === "expired" || state === "mismatch") return "text-destructive";
  return "";
}

function rowSlug(secretName: string): string {
  const first = secretName.split(/[^A-Za-z0-9]+/).find(Boolean) ?? secretName;
  return first.toLowerCase();
}

export function ProtectedOperatorApp(): ReactElement {
  const [view, setView] = useState<View>("overview");
  const [status, setStatus] = useState<OperatorStatus | null>(null);
  const [secretFilter, setSecretFilter] = useState("");
  const secretQuery = secretFilter.trim().toLowerCase();
  const [secrets, setSecrets] = useState<string[]>([]);
  const visibleSecrets = secrets.filter(name => name.toLowerCase().includes(secretQuery));
  const [enrollments, setEnrollments] = useState<Enrollment[]>([]);
  const [agents, setAgents] = useState<AgentRow[]>([]);
  const [requests, setRequests] = useState<RequestRow[]>([]);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  const [outcomes, setOutcomes] = useState<Record<string, OutcomeState>>({});
  const [busy, setBusy] = useState<Record<string, boolean>>({});
  const [notice, setNotice] = useState("");
  const [loadError, setLoadError] = useState("");
  const [loaded, setLoaded] = useState(false);

  const [search, setSearch] = useState("");
  const [stateFilter, setStateFilter] = useState("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const [newRequestOpen, setNewRequestOpen] = useState(false);
  const [newSecret, setNewSecret] = useState("");
  const [newAgent, setNewAgent] = useState("");
  const [newDuration, setNewDuration] = useState("1h");
  const [newUses, setNewUses] = useState("1");
  const [newRequestError, setNewRequestError] = useState("");

  const [enrollOpen, setEnrollOpen] = useState(false);
  const [agentQueryError, setAgentQueryError] = useState("");
  const agentRead = useRef(0);
  const [agentState, setAgentState] = useState("all");
  const [agentFilter, setAgentFilter] = useState("");
  const matchingAgents = agents.filter(agent => (agentState === "all" || agent.state === agentState) &&
    agent.name.toLowerCase().includes(agentFilter.trim().toLowerCase()));
  const [enrollName, setEnrollName] = useState("");
  const selectedAgent = matchingAgents.find(agent => agent.name === enrollName);
  const [enrollError, setEnrollError] = useState("");
  const [enrollAgent, setEnrollAgent] = useState("");

  const [fetchTarget, setFetchTarget] = useState<RequestRow | null>(null);
  const [fetchError, setFetchError] = useState("");

  const [tokenInfo, setTokenInfo] = useState<RequestRow | null>(null);
  const [runToken, setRunToken] = useState("");
  const [runAgent, setRunAgent] = useState("");
  const [runCommand, setRunCommand] = useState("");
  const [runConfirmOpen, setRunConfirmOpen] = useState(false);
  const [runError, setRunError] = useState("");
  const [outputVisible, setOutputVisible] = useState(false);
  const [runResult, setRunResult] = useState("");
  const [prefCommand, setPrefCommand] = useState(() => {
    try {
      if (desktop) return "";
      const stored = window.localStorage.getItem("keyspout.operator.defaultCommand") || "";
      return stored.trim() === "env" ? "" : stored;
    } catch {
      return "";
    }
  });
  const [prefMessage, setPrefMessage] = useState("");
  useEffect(() => {
    if (!desktop) return;
    let active = true;
    api("/desktop/command", {}).then(saved => {
      const current = saved["value"];
      if (active && typeof current === "string" && current.trim() !== "env") {
        setPrefCommand(current);
      }
    }).catch(() => { if (active) setPrefMessage("Could not read the app preference."); });
    return () => { active = false; };
  }, []);

  const initialisedView = useRef(false);
  const initialised = useRef(false);

  const setBusyKey = (key: string, value: boolean): void => {
    setBusy((prev) => ({ ...prev, [key]: value }));
  };

  const showOutcome = (key: string, ans: Answer, okHead?: string): void => {
    const receipts: Record<string,string> = {
      "status-out": "Account status updated",
      "agents-out": "Agent list updated", "poll-out": "Request status updated"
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

  const errorText = (error: unknown): string =>
    error instanceof ApiError && typeof error.doc["stderr"] === "string"
      ? String(error.doc["stderr"])
      : errorMessage(error);

  async function loadStatus(): Promise<void> {
    try {
      const ans = await invoke(["status"]);
      if (ans.ok && ans.document) {
        setStatus(ans.document as unknown as OperatorStatus);
      }
      showOutcome("status-out", ans);
    } catch (error) {
      showError("status-out", errorText(error));
    }
  }

  async function loadCatalog(): Promise<void> {
    try {
      const ans = await invoke(["share", "catalog"]);
      if (ans.ok && ans.document) {
        setSecrets(asArray<string>(ans.document["secrets"]));
        const catalogAgents = asArray<Enrollment>(ans.document["agents"]);
        setEnrollments(catalogAgents);
      }
      // The raw catalog includes every public secret name, even when the list is filtered.
      if (ans.ok && ans.document) {
        setOutcomes(prev => {
          const next = { ...prev };
          delete next["catalog-out"];
          return next;
        });
      } else {
        showError("catalog-out", "Could not read the public catalog. Refresh to try again.");
      }
    } catch {
      showError("catalog-out", "Could not refresh the public catalog.");
    }
  }

  async function loadAgents(): Promise<void> {
    const generation = ++agentRead.current;
    try {
      const ans = await invoke(["agent", "list"]);
      if (generation !== agentRead.current) return;
      if (ans.ok && Array.isArray(ans.document?.agents)) {
        setAgentQueryError("");
        setAgents(asArray<AgentRow>(ans.document["agents"]));
      } else {
        setAgents([]);
        setAgentQueryError("Agent status unavailable. Refresh before signing.");
      }
      showOutcome("agents-out", ans);
    } catch (error) {
      if (generation !== agentRead.current) return;
      setAgents([]);
      setAgentQueryError("Agent status unavailable. Refresh before signing.");
      showError("agents-out", errorText(error));
    }
  }

  const requestRead = useRef(0);
  async function loadRequests(): Promise<void> {
    const generation = ++requestRead.current;
    setBusyKey("reading", true);
    try {
      const ans = await invoke(["share", "requests-own"]);
      if (generation !== requestRead.current) return;
      if (ans.ok && Array.isArray(ans.document?.["requests"])) {
        const rows = asArray<RequestRow>(ans.document["requests"]);
        setRequests(rows);
        if (!initialisedView.current && rows[0]) { setSelectedId(rows[0].request_id); setView("requests"); }
        initialisedView.current = true;
        const at = ans.document["checked_at"];
        setCheckedAt(typeof at === "number" ? at : Math.floor(Date.now() / 1000));
        setLoadError("");
      } else {
        setLoadError("Request list is stale. Refresh to retry.");
        showOutcome("poll-out", ans);
      }
    } catch (error) {
      if (generation === requestRead.current) setLoadError(errorText(error));
    } finally {
      if (generation === requestRead.current) setBusyKey("reading", false);
    }
  }

  async function refreshAll(): Promise<void> {
    await Promise.all([loadStatus(), loadCatalog(), loadAgents(), loadRequests()]);
  }

  useEffect(() => {
    if (initialised.current) return;
    initialised.current = true;
    void refreshAll().finally(() => setLoaded(true));
    // Initial read models only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    // The initial refresh already reads the catalog for Overview.
    if (!loaded) return;
    if (view === "requests") void loadRequests();
    if (view === "agents" || view === "requests" || view === "overview") void loadAgents();
    if (view === "overview" || view === "requests") void loadCatalog();
    // View transitions load non-secret read models.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return requests.filter((item) => {
      const state = item.status === "approved" && item.fetched && item.token ? "fetched" : item.status;
      if (stateFilter !== "all" && state !== stateFilter) return false;
      if (!query) return true;
      return (
        item.secret_name.toLowerCase().includes(query) ||
        item.agent.toLowerCase().includes(query) ||
        item.request_id.toLowerCase().includes(query)
      );
    });
  }, [requests, search, stateFilter]);

  const selected = useMemo(
    () => filtered.find((item) => item.request_id === selectedId) ?? null,
    [filtered, selectedId],
  );

  const [clock, setClock] = useState(Date.now());
  useEffect(() => {
    const tick = window.setInterval(() => setClock(Date.now()), 1000);
    return () => window.clearInterval(tick);
  }, []);
  const valid = (row: RequestRow) => row.expires_at == null || row.expires_at * 1000 > clock;
  const readyToFetch = requests.filter(item => item.status === "approved" && !item.fetched && valid(item));
  const fetchedRequests = requests.filter(item => item.status === "approved" && item.fetched && item.token && valid(item));
  const localAgentNames = useMemo(() => agents.filter(agent => agent.approved && agent.state !== "mismatch").map((agent) => agent.name), [agents]);

  useEffect(() => {
    if (view === "requests" && selectedId && selected) {
      document.querySelector<HTMLElement>('[data-testid="operator-request-detail"]')?.focus({preventScroll: true});
    }
  }, [selectedId, view]);

  // Every entry point starts a fresh draft. Never carry a previous use limit forward.
  function openRequest(secret = secrets[0] ?? "", agent = localAgentNames[0] ?? "") {
    setNewSecret(secret);
    setNewAgent(agent);
    setNewDuration("1h");
    setNewUses("1");
    setNewRequestError("");
    setNewRequestOpen(true);
  }

  async function createRequest(): Promise<void> {
    const secretName = newSecret.trim();
    const agentName = newAgent.trim();
    const duration = newDuration.trim() || "1h";
    const uses = newUses.trim() || "1";
    if (!secretName || !agentName) {
      setNewRequestError("Enter both a secret name and an agent.");
      return;
    }
    if (!localAgentNames.includes(agentName) || !/^[1-9]\d*$/.test(uses)) {
      setNewRequestError("Choose an approved agent and a positive use count.");
      return;
    }
    if (busy["new-request"]) return;
    setBusyKey("new-request", true);
    setNewRequestError("");
    try {
      const ans = await invoke([
        "share",
        "request",
        secretName,
        "--agent",
        agentName,
        "--for",
        duration,
        "--uses",
        uses,
      ]);
      if (!ans.ok) {
        setNewRequestError(ans.stderr.trim() || "The request was refused.");
        return;
      }
      const id = typeof ans.document?.["request_id"] === "string" ? ans.document["request_id"] : null;
      setStateFilter("all");
      setSearch("");
      if (id) setSelectedId(id);
      setNotice("Signed request created. No token exists until the Keyspout app approves it.");
      showOutcome("req-out", ans, "Signed request created");
      setNewRequestOpen(false);
      setNewSecret("");
      setView("requests");
      await loadRequests();
    } catch (error) {
      setNewRequestError(errorText(error));
    } finally {
      setBusyKey("new-request", false);
    }
  }

  async function refreshSelected(): Promise<void> {
    if (!selected) return;
    setBusyKey("refresh", true);
    try {
      const ans = await invoke(["share", "status", selected.request_id, "--agent", selected.agent]);
      showOutcome("poll-out", ans);
      if (ans.ok) await loadRequests();
      else setLoadError("Status is stale. Refresh before continuing.");
    } catch (error) {
      setLoadError("Status is stale. Refresh before continuing.");
      showError("poll-out", errorText(error));
    } finally {
      setBusyKey("refresh", false);
    }
  }

  async function confirmFetch(): Promise<void> {
    if (!fetchTarget || busy["fetch"]) return;
    if (fetchTarget.expires_at && fetchTarget.expires_at * 1000 <= Date.now()) {
      setFetchError("This request expired. Cancel and refresh.");
      return;
    }
    setBusyKey("fetch", true);
    setFetchError("");
    try {
      const ans = await invoke(["share", "fetch", fetchTarget.request_id, "--agent", fetchTarget.agent]);
      if (!ans.ok) {
        setFetchError(ans.stderr.trim() || "The fetch was refused.");
        showOutcome("poll-out", ans);
        return;
      }
      showOutcome("poll-out", ans, "Fetched");
      setNotice("Token fetched. Select Run to review the command.");
      setFetchTarget(null);
      await loadRequests();
    } catch (error) {
      setFetchError(errorText(error));
    } finally {
      setBusyKey("fetch", false);
    }
  }

  function openRunFor(item: RequestRow): void {
    if (!item.fetched || !item.token || !valid(item)) return;
    setRunToken(item.token);
    setRunAgent(item.agent);
    setRunCommand(prefCommand);
    setRunResult("");
    setRunError("");
    setView("run");
  }

  function reviewRun(): void {
    if (!runToken.trim() || !runAgent.trim()) {
      setRunError("Select a fetched request or enter its token path and agent.");
      return;
    }
    if (splitCommand(runCommand).length === 0) {
      setRunError("Enter a command to run with the shared value.");
      return;
    }
    setRunError("");
    setRunConfirmOpen(true);
  }

  async function confirmRun(): Promise<void> {
    const command = splitCommand(runCommand);
    if (!runToken.trim() || !runAgent.trim() || command.length === 0 || busy["run"]) return;
    if (requests.some(item => item.token === runToken.trim() && item.expires_at && item.expires_at * 1000 <= Date.now())) {
      setRunConfirmOpen(false);
      setRunError("Token expired. Request a new share.");
      return;
    }
    const epoch = runEpoch.current;
    setOutputVisible(false);
    setRunResult("");
    setBusyKey("run", true);
    setRunError("");
    setRunConfirmOpen(false);
    try {
      const ans = await invoke([
        "run",
        "--token",
        runToken.trim(),
        "--agent",
        runAgent.trim(),
        "--",
        ...command,
      ]);
      if (epoch !== runEpoch.current) return;
      if (ans.ok) {
        // Preserve the command output. An empty assignment is distinct from hidden output.
        const out = `Exit ${ans.exit}\n${ans.stdout}${ans.stderr}`;
        setRunResult(out);
      } else {
        const message = ans.stderr.trim() || `Refused (exit ${ans.exit})`;
        setRunError("Command refused. Review output for details.");
        setRunResult(`Refused (exit ${ans.exit})\n${message}`);
      }
    } catch (error) {
      if (epoch === runEpoch.current) setRunError("Run status unavailable. Check the command before retrying.");
    } finally {
      setBusyKey("run", false);
    }
  }

  function openEnroll(): void {
    const name = enrollName.trim();
    if (!name) {
      showError("enroll-out", "Enter an agent name.");
      return;
    }
    setEnrollAgent(name);
    setEnrollError("");
    setEnrollOpen(true);
  }

  async function confirmEnroll(): Promise<void> {
    if (!enrollAgent) return;
    setBusyKey("enroll", true);
    setEnrollError("");
    try {
      const ans = await invoke(["agent", "enroll", enrollAgent]);
      if (!ans.ok) {
        setEnrollError(ans.stderr.trim() || "Enrollment was refused.");
        return;
      }
      showOutcome("enroll-out", ans, "Enrollment request written");
      setEnrollOpen(false);
      setEnrollName("");
      setAgentState("all");
      setAgentFilter("");
      await Promise.all([loadAgents(), loadCatalog()]);
    } catch (error) {
      setEnrollError(errorText(error));
    } finally {
      setBusyKey("enroll", false);
    }
  }

  async function doTeam(): Promise<void> {
    setBusyKey("team", true);
    try {
      const ans = await invoke(["team", "list"]);
      showOutcome("team-out", ans);
    } catch (error) {
      showError("team-out", errorText(error));
    } finally {
      setBusyKey("team", false);
    }
  }

  async function savePreference(): Promise<void> {
    const value = prefCommand.trim();
    setPrefCommand(value);
    try {
      if (desktop) {
        await api("/desktop/command", {value});
        setPrefMessage("Saved in Operator on this Mac. Use only nonsecret arguments.");
        return;
      }
      window.localStorage.setItem("keyspout.operator.defaultCommand", value);
      setPrefMessage("Preference saved in this browser. Use only nonsecret arguments.");
    } catch {
      setPrefMessage(desktop ? "Could not save this app preference." : "This browser did not allow saving the preference.");
    }
  }

  useEffect(() => {
    const hide = () => setOutputVisible(false);
    window.addEventListener("blur", hide);
    return () => window.removeEventListener("blur", hide);
  }, []);

  const runEpoch = useRef(0);
  useEffect(() => {
    runEpoch.current++;
    setRunResult("");
    setRunError("");
    setOutputVisible(false);
  }, [view, runToken, runAgent, runCommand]);

  const meta = VIEW_META[view];
  const actionable = selected && !loadError && !busy["reading"] && valid(selected);
  const canFetch = actionable && selected !== null && selected.status === "approved" && !selected.fetched;
  const outputName = requests.find(row => row.token === runToken.trim() && row.agent === runAgent.trim())?.secret_name;
  const canRun = actionable && selected !== null && selected.status === "approved" && selected.fetched && Boolean(selected.token);

  const catalogRefresh = (
    <Button id="catalog-go" data-testid="catalog-go" size="sm" variant="outline" onClick={() => { void loadCatalog(); void loadAgents(); }}>
      <RefreshCw /> Refresh
    </Button>
  );
  const secretList = (
    <div>
      <h3 className="mb-2 text-base font-semibold">Secrets ({secrets.length})</h3>
      <div className="mb-3 flex items-center gap-2">
        {catalogRefresh}
        <Input aria-label="Filter secret names" placeholder="Filter secret names"
          value={secretFilter} onChange={event => setSecretFilter(event.target.value)} />
      </div>
      {visibleSecrets.length === 0 ? (
        <p className="text-muted-foreground">
          {secrets.length ? "No matching secrets." : "No public secret names yet."}
        </p>
      ) : (
        <div className="max-h-80 overflow-y-auto divide-y rounded-lg border" role="list" aria-label="Public secrets">
          {visibleSecrets.map(name => (
            <div key={name} role="listitem" className="flex min-w-0 flex-wrap items-center gap-3 p-3">
              <strong className="min-w-32 flex-1 break-all font-mono text-sm">{name}</strong>
              <Button aria-label={`Request ${name}`} onClick={() => openRequest(name, "")}>
                <ClipboardList /> Request
              </Button>
            </div>
          ))}
        </div>
      )}
    </div>
  );

  return (
    <div className="protected-role operator-role flex h-screen flex-col overflow-hidden bg-background text-foreground">
      <header className="flex min-h-12 shrink-0 flex-wrap items-center justify-between gap-3 border-b px-4 py-2">
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex size-7 items-center justify-center rounded-md bg-primary text-[10px] font-bold text-primary-foreground">
            KS
          </span>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold">Keyspout</div>
            <div className="truncate text-[11px] text-muted-foreground">Operator account</div>
          </div>
          <Badge variant="outline" className="text-primary">
            Protected Operator
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span id="account-note" className="text-xs text-muted-foreground">
            This account cannot open the vault
          </span>
          <span
            id="state-chip"
            data-testid="state-chip"
            className="rounded-md border border-primary/40 px-2 py-1 text-xs text-primary"
          >
            operator
          </span>
          <Button
            id="refresh-btn"
            data-testid="operator-refresh"
            variant="ghost"
            size="sm"
            disabled={busy["refresh-all"] === true}
            onClick={() => {
              setBusyKey("refresh-all", true);
              void refreshAll().finally(() => setBusyKey("refresh-all", false));
            }}
          >
            <RefreshCw /> Refresh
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
                  data-testid={`operator-nav-${item.id}`}
                  aria-current={active ? "page" : undefined}
                  onClick={() => { initialisedView.current = true; setView(item.id); }}
                  className={
                    active
                      ? "relative flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-md bg-accent px-3 py-2 text-left text-sm font-medium text-accent-foreground md:w-full md:rounded-none md:px-4 md:py-2.5"
                      : "relative flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-md px-3 py-2 text-left text-sm text-muted-foreground hover:bg-accent/40 hover:text-foreground md:w-full md:rounded-none md:px-4 md:py-2.5"
                  }
                >
                  {item.icon}
                  {item.label}
                  {item.id === "agents" && agents.some(row => row.state === "mismatch") &&
                    <Badge className="ml-auto" aria-label="Agent keys differ">!</Badge>}
                  {item.id === "requests" && !loadError && readyToFetch.length > 0 &&
                    <Badge className="ml-auto">{readyToFetch.length}</Badge>}
                </button>
              );
            })}
          </div>
          <div className="hidden border-t p-4 text-[11px] leading-relaxed text-muted-foreground md:block">
            Account-local service
            <br />
            No vault access, no review or recovery controls
          </div>
        </nav>

        <main className="min-w-0 flex-1 overflow-y-auto">
          <div className="px-4 pt-5 sm:px-6">
            <h1 className="text-2xl font-semibold tracking-tight">{meta.title}</h1>
            <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{meta.desc}</p>
            <div className="mt-2 flex items-center gap-2 border-b pb-4 text-xs text-muted-foreground">
              <span className="font-medium text-primary">Protected Operator</span>
              <span aria-hidden>·</span>
              <span>{!loaded ? "Loading…" : loadError ? "Refresh to check requests" :
                checkedAt ? "Requests checked " + fmtTime(checkedAt) : "Requests not checked yet"}</span>
            </div>
          </div>

          <div className="grid gap-4 p-4 sm:p-6">
            {loadError && (
              <p data-testid="operator-load-error" role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
                {loadError}
              </p>
            )}

            {view === "overview" && (
              <>
                <div className="grid gap-4 lg:grid-cols-2">
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <ShieldCheck className="size-4" /> Protected binding
                      </CardTitle>
                      <CardDescription>This account signs and runs requests; the Keyspout account owns the vault.</CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-2 text-sm">
                      <div>
                        <span className="text-muted-foreground">Role: </span>
                        Protected Operator
                      </div>
                      <div>
                        <span className="text-muted-foreground">Operator account: </span>
                        <span className="font-mono">{status?.operator_account ?? status?.account ?? "-"}</span>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Keyspout account: </span>
                        <span className="font-mono">{status?.keyspout_account ?? "-"}</span>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Vault id: </span>
                        <span className="break-all font-mono text-xs">{status?.vault_id ?? "-"}</span>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Home: </span>
                        <span className="break-all font-mono text-xs">{status?.home ?? "-"}</span>
                      </div>
                      <div className="flex flex-wrap gap-2 pt-1">
                        <Button id="status-go" data-testid="status-go" size="sm" variant="outline" onClick={() => void loadStatus()}>
                          <RefreshCw /> Read status
                        </Button>
                      </div>
                      <OutcomeBox id="status-out" outcome={outcomes["status-out"] ?? null} />
                    </CardContent>
                  </Card>

                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Boxes className="size-4" /> Public catalog
                      </CardTitle>
                      <CardDescription>Choose a secret on Requests to request access.</CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-3 text-sm" data-testid="public-catalog">
                      <dl className="grid grid-cols-3 gap-3" data-testid="catalog-stats">
                        {[
                          ["Secrets", secrets.length],
                          ["Approved agents", enrollments.length],
                          ["Agents available here", agentQueryError ? "Unavailable" : localAgentNames.length],
                        ].map(([label, count]) => (
                          <div key={label} className="grid content-start gap-1">
                            <dt className="text-xs text-muted-foreground">{label}</dt>
                            <dd className="text-xl font-semibold tabular-nums">{outcomes["catalog-out"]?.ok === false ? "-" : count}</dd>
                          </div>
                        ))}
                      </dl>
                      {catalogRefresh}
                      <Separator />
                      <div>
                        <div className="text-xs text-muted-foreground">Approved public enrollments ({enrollments.length})</div>
                        {enrollments.length === 0 ? (
                          <p className="mt-1 text-sm text-muted-foreground">No approved agents yet.</p>
                        ) : (
                          <ul className="mt-1 grid gap-2">
                            {enrollments.map((enrollment) => (
                              <li key={enrollment.name} className="rounded-md border p-2">
                                <div className="font-mono text-sm">{enrollment.name}</div>
                                <div className="break-all font-mono text-xs text-muted-foreground">
                                  recipient {enrollment.recipient_key_id ?? "-"} ({enrollment.recipient_fingerprint ?? "-"})
                                </div>
                                <div className="break-all font-mono text-xs text-muted-foreground">
                                  request {enrollment.request_key_id ?? "-"} ({enrollment.request_fingerprint ?? "-"})
                                </div>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                      <OutcomeBox id="catalog-out" outcome={outcomes["catalog-out"] ?? null} />
                    </CardContent>
                  </Card>
                </div>

                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <ListChecks className="size-4" /> Next handoff
                    </CardTitle>
                    <CardDescription>What this account does next; the Keyspout account approves the request.</CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-2 text-sm">
                    <div className="next-action grid gap-2">
                      <strong>{loadError ? "Refresh requests" : readyToFetch.length + " ready to fetch"}</strong>
                      <p>{agentQueryError || (localAgentNames.length ? "Open requests to check decisions." :
                        agents.some(row => row.state === "mismatch") ? "Check mismatched agent keys before signing." :
                        agents.some(row => row.state === "pending") ? "Waiting for Keyspout to approve enrollment." : "Enroll your first agent.")}</p>
                      {!!readyToFetch.length && !loadError && <Button className="w-fit" onClick={() => {
                        setSearch(""); setStateFilter("approved"); setSelectedId(readyToFetch[0]?.request_id ?? null); setView("requests");
                      }}>Review approved requests</Button>}
                    </div>
                    <p>{status?.next ?? "Enroll an agent, create a signed share request, and let the Keyspout app review and approve it."}</p>
                    <div className="flex flex-wrap gap-2 pt-1">
                      <Button size="sm" onClick={() => setView("agents")}>
                        <UsersRound /> Open agents
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => setView("requests")}>
                        <ClipboardList /> Open requests
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => setView("run")}>
                        <Play /> Open run
                      </Button>
                    </div>
                    <div className="grid gap-2 pt-2 text-xs text-muted-foreground sm:grid-cols-3">
                      <div className="rounded-md border p-2">
                        Local agents: <strong className="text-foreground">{agents.length}</strong>
                      </div>
                      <div className="rounded-md border p-2">
                        Own requests: <strong className="text-foreground">{requests.length}</strong>
                      </div>
                      <div className="rounded-md border p-2">
                        Fetched tokens: <strong className="text-foreground">{fetchedRequests.length}</strong>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              </>
            )}

            {view === "agents" && (
              <Card id="agents-card">
                <CardHeader>
                  <CardTitle data-testid="screen-agents-header" className="flex items-center gap-2">
                    <KeyRound className="size-4" /> Agent identities
                  </CardTitle>
                  <CardDescription data-testid="screen-agents-description">
                    Select an agent to compare both fingerprints with Keyspout. Refresh after approval to request access. Private keys stay on this account.
                  </CardDescription>
                </CardHeader>
                <CardContent className="grid gap-4">
                  {agentQueryError && <p role="alert">{agentQueryError}</p>}
                  <div className="flex flex-wrap gap-2">
                    {["all","pending","approved","mismatch","ready"].map(state =>
                      <Button key={state} size="sm" variant={agentState === state ? "default" : "outline"}
                        aria-pressed={state === agentState} onClick={() => setAgentState(state)}>
                        {state} · {agents.filter(row => state === "all" || row.state === state).length}
                      </Button>)}
                  </div>
                  <Input type="search" aria-label="Filter local agents" placeholder="Search local agents" value={agentFilter}
                    onChange={event => setAgentFilter(event.target.value)} />
                  <div className="overflow-hidden rounded-md border">
                    <Table className="agent-list">
                      <TableHeader>
                        <TableRow>
                          <TableHead>Name</TableHead>
                          <TableHead>State</TableHead>
                          <TableHead>Recipient key ID</TableHead>
                          <TableHead>Request key ID</TableHead>
                          <TableHead>Created</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {matchingAgents.map((agent) => (
                          <TableRow
                            key={agent.name}
                            data-testid={`screen-agents-row-${agent.name}`}
                            className="cursor-pointer"
                            aria-selected={enrollName === agent.name}
                            onClick={() => setEnrollName(agent.name)}
                          >
                            <TableCell><button type="button" className="font-mono font-medium underline" aria-pressed={enrollName === agent.name}>{agent.name}</button></TableCell>
                            <TableCell>
                              <Badge variant="outline" className={stateBadgeClass(agent.state)}>
                                {agent.state}
                              </Badge>
                              <p className="whitespace-normal text-xs">{agent.state === "mismatch" ? "Signing blocked. Verify both fingerprints with Keyspout." :
                                agent.approved ? "Ready to request" :
                                agent.enrollment_request ? "Waiting for Keyspout." : "Enroll this agent."}</p>
                              {localAgentNames.includes(agent.name) && <Button size="sm" className="mt-2 gap-1.5 rounded-lg"
                                onClick={event => {
                                  event.stopPropagation();
                                  openRequest(undefined, agent.name);
                                }}><ClipboardList /> New signed request</Button>}
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {agent.recipient_key_id}
                            </TableCell>
                            <TableCell className="font-mono text-xs">
                              {agent.request_key_id}
                            </TableCell>
                            <TableCell>{fmtTime(agent.created_at)}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                  {selectedAgent && (
                    <section className="grid min-w-0 gap-2 rounded-md border p-4" aria-label="Agent fingerprints" aria-live="polite">
                      <strong>{selectedAgent.name}</strong>
                      <span>Recipient fingerprint</span><code className="break-all">{selectedAgent.recipient_fingerprint ?? "Unavailable"}</code>
                      <span>Request fingerprint</span><code className="break-all">{selectedAgent.request_fingerprint ?? "Unavailable"}</code>
                    </section>
                  )}
                  {!!agents.length && !matchingAgents.length && <Button variant="outline"
                    onClick={() => {setAgentFilter(""); setAgentState("all");}}>Clear agent filters</Button>}
                  {!agentQueryError && agents.length === 0 && (
                    <div id="agents-empty" data-testid="agents-empty" className="rounded-md border p-5 text-center text-sm text-muted-foreground">
                      <strong className="block text-foreground">No agents yet.</strong>
                      Enroll one with <code>agent enroll</code>.
                    </div>
                  )}
                  <Separator />
                  {agents.some(row => row.enrollment_request && !row.approved) && <div className="next-action">
                    <strong>Waiting for enrollment</strong>
                    <p>Ask Keyspout to open Agents → Pending. Compare both fingerprints over a trusted channel, then refresh.</p>
                  </div>}
                  <div className="grid gap-2 sm:max-w-md">
                    <label className="grid gap-1 text-xs text-muted-foreground">
                      Agent name
                      <Input
                        id="enroll-agent"
                        data-testid="enroll-agent"
                        autoComplete="off"
                        placeholder="build"
                        value={enrollName}
                        onChange={(event) => setEnrollName(event.target.value)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") openEnroll();
                        }}
                      />
                    </label>
                    <div>
                      <Button id="enroll-go" data-testid="enroll-go" onClick={openEnroll}
                        disabled={agents.some(agent => agent.name === enrollName.trim() && (agent.approved || agent.state === "mismatch" || agent.state === "pending"))}>
                        <UsersRound /> Enroll agent
                      </Button>
                      <Button variant="outline" onClick={() => void loadAgents()}>Refresh enrollment status</Button>
                    </div>
                  </div>
                  <OutcomeBox id="enroll-out" outcome={outcomes["enroll-out"] ?? null} />
                </CardContent>
              </Card>
            )}

            {view === "requests" && (
              <div className="grid min-w-0 gap-4">
                <Card>
                  <CardContent>
                    {secretList}
                    <OutcomeBox id="catalog-out" outcome={outcomes["catalog-out"] ?? null} />
                  </CardContent>
                </Card>
                <div className={"request-workspace" + (selected ? " has-detail" : "")}>
                  <Card id="requests-card">
                    <CardHeader>
                      <CardTitle data-testid="screen-operator-requests-header" className="flex items-center gap-2">
                        <ClipboardList className="size-4" /> My requests
                      </CardTitle>
                      <CardDescription>
                        Choose a request to check its status and next action.
                      </CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-3">
                      <div className="flex flex-wrap items-end gap-2">
                        <Button
                          id="req-new"
                          data-testid="screen-operator-requests-add"
                          onClick={() => openRequest()}
                        >
                          <ClipboardList /> New signed request
                        </Button>
                        <label className="relative grid flex-1 gap-1 text-xs text-muted-foreground">
                          Search shares
                          <Search className="pointer-events-none absolute left-2.5 top-[26px] size-3.5 text-muted-foreground" />
                          <Input
                            id="operator-requests-search"
                            data-testid="screen-operator-requests-search"
                            aria-label="Search shares"
                            className="pl-8"
                            autoComplete="off"
                            placeholder="Search secret, agent or request id"
                            value={search}
                            onChange={(event) => { setSelectedId(null); setSearch(event.target.value); }}
                          />
                        </label>
                        <label className="grid gap-1 text-xs text-muted-foreground">
                          State
                          <select
                            id="operator-requests-state"
                            data-testid="screen-operator-requests-state"
                            className="h-9 rounded-md border bg-input px-2.5 text-sm text-foreground"
                            value={stateFilter}
                            onChange={(event) => { setSelectedId(null); setStateFilter(event.target.value); }}
                          >
                            <option value="all">all</option>
                            <option value="pending">pending</option>
                            <option value="approved">approved</option>
                            <option value="fetched">fetched</option>
                            <option value="denied">denied</option>
                            <option value="expired">expired</option>
                          </select>
                        </label>
                      </div>
                      <div className="max-h-[48vh] overflow-auto rounded-md border">
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead>Secret</TableHead>
                              <TableHead>Agent</TableHead>
                              <TableHead>ID</TableHead>
                              <TableHead>State</TableHead>
                              <TableHead>Expires</TableHead>
                              <TableHead>Uses</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {filtered.map((item) => (
                              <TableRow
                                key={item.request_id}
                                data-testid={`screen-operator-requests-row-${rowSlug(item.secret_name)}`}
                                data-request-id={item.request_id}
                                className={
                                  selectedId === item.request_id
                                    ? "cursor-pointer bg-accent/50"
                                    : "cursor-pointer"
                                }
                                tabIndex={0}
                                aria-selected={selectedId === item.request_id}
                                onKeyDown={event => {
                                  if (event.key === "Enter" || event.key === " ") {
                                    event.preventDefault();
                                    setSelectedId(item.request_id);
                                  }
                                }}
                                onClick={() => setSelectedId(item.request_id)}
                              >
                                <TableCell className="font-mono">{item.secret_name}</TableCell>
                                <TableCell>{item.agent}</TableCell>
                                <TableCell title={item.request_id}>{item.request_id.slice(-8)}</TableCell>
                                <TableCell>
                                  <Badge variant="outline" className={stateBadgeClass(item.status)}>
                                    {item.fetched && item.token ? "Fetched" : item.status}
                                  </Badge>
                                </TableCell>
                                <TableCell>{fmtTime(item.expires_at)}</TableCell>
                                <TableCell>{item.uses ?? "-"}</TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      </div>
                      {checkedAt && !loadError && filtered.length === 0 && (
                        <div data-testid="screen-operator-requests-empty" className="rounded-md border p-5 text-center text-sm text-muted-foreground">
                          <strong className="block text-foreground">No shares match this filter</strong>
                          Clear the search or choose another state. No rows were invented.
                          <div className="mt-2">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => {
                                setSearch("");
                                setStateFilter("all");
                              }}
                            >
                              Clear the filter
                            </Button>
                          </div>
                        </div>
                      )}
                      {loadError && <Button variant="outline" onClick={() => void loadRequests()}>Retry</Button>}
                      <div data-testid="screen-operator-requests-count" className="text-xs text-muted-foreground">
                        {loadError && !checkedAt ? "Requests unavailable" : busy["reading"] && !checkedAt ? "Loading…" : filtered.length === 0 ? "0–0 of 0" : `1–${filtered.length} of ${filtered.length}`}
                      </div>
                      {notice && (
                        <p data-testid="operator-request-created" className="rounded-md border border-primary/30 bg-primary/5 p-2 text-sm text-primary">
                          {notice}
                        </p>
                      )}
                      {loadError && (
                        <p role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-sm text-destructive">
                          {loadError}
                        </p>
                      )}
                      <div role="status" className="text-xs text-muted-foreground">
                        {busy["reading"] ? "Refreshing…" : checkedAt ? "Updated " + fmtTime(checkedAt) : "Awaiting first read"}
                      </div>
                      <OutcomeBox id="poll-out" outcome={outcomes["poll-out"] ?? null} />
                    </CardContent>
                  </Card>

                  <Card data-testid="operator-request-detail" tabIndex={-1}>
                    <Button className="mx-4 min-[1120px]:hidden" variant="ghost" onClick={() => {
                      setSelectedId(null);
                      requestAnimationFrame(() => document.getElementById("operator-requests-search")?.focus());
                    }}>← All requests</Button>
                    <CardHeader>
                      <CardTitle>
                        {selected ? selected.secret_name : "Select a request"}
                      </CardTitle>
                      <CardDescription>
                        {selected
                          ? selected.next ?? "Inspect the signed metadata and choose the next valid action."
                          : "Choose a row above to inspect its signed status and allowed next actions."}
                      </CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-3">
                      {selected ? (
                        <>
                          <p className="break-all font-mono text-xs">Request {selected.request_id}</p>
                          <ol className="request-steps">{["Signed", "Approved", "Fetched", "Run"].map((step, index) =>
                            <li key={step} data-active={index <= (selected.fetched && selected.token ? 2 : selected.status === "approved" ? 1 : 0)}>{step}</li>)}</ol>
                          <p className="next-action">{loadError ? "Refresh the list to verify the current state." :
                            busy["reading"] ? "Checking request status…" : selected.status === "denied" ? "Denied. No token was issued." :
                            !valid(selected) ? "Expired. Create a new request." : canRun ? "Ready to run. Check the command before using this token." :
                            canFetch ? "Ready to fetch. Fetching consumes no uses." : "Waiting for Keyspout. Refresh to check the decision."}</p>
                          <RequestDetails selected={selected} />
                          <div className="flex flex-wrap gap-2">
                            <Button
                              id="poll-go"
                              data-testid="screen-operator-requests-refresh"
                              size="sm"
                              variant="outline"
                              disabled={busy["refresh"] === true}
                              onClick={() => void refreshSelected()}
                            >
                              <RefreshCw /> Refresh status
                            </Button>
                            {canFetch && <Button
                              id="fetch-go"
                              data-testid="screen-operator-requests-fetch"
                              size="sm"
                              variant="default"
                              disabled={!canFetch || busy["fetch"] === true}
                              onClick={() => {
                                setFetchError("");
                                setFetchTarget(selected);
                              }}
                            >
                              Fetch approved token
                            </Button>}
                            {canRun && <Button
                              id="operator-run-open"
                              data-testid="screen-operator-requests-run"
                              size="sm"
                              disabled={!canRun}
                              onClick={() => openRunFor(selected)}
                            >
                              <Play /> Run fetched token
                            </Button>}
                          </div>
                        </>
                      ) : (
                        <p className="text-sm text-muted-foreground">
                          No request is selected. Select a row or create a new signed request.
                        </p>
                      )}
                      <OutcomeBox id="req-out" outcome={outcomes["req-out"] ?? null} />
                    </CardContent>
                  </Card>
                </div>
              </div>
            )}

            {view === "run" && (
              <Card id="run-card">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Play className="size-4" /> Run a fetched token
                  </CardTitle>
                  <CardDescription>
                    Select a token, then enter a command. Only that command receives the secret in its environment. A copied token and private key can bypass the use limit.
                  </CardDescription>
                </CardHeader>
                <CardContent className="grid gap-4">
                  <div>
                    <div className="text-xs text-muted-foreground">Available tokens</div>
                    {fetchedRequests.length === 0 ? (
                      <p data-testid="fetched-empty" className="mt-2 rounded-md border p-3 text-sm text-muted-foreground">
                        No fetched token yet. Approve a request in the Keyspout account and fetch it from Requests first.
                      </p>
                    ) : (
                      <ul className="mt-2 grid gap-2">
                        {fetchedRequests.map(item => {
                          const active = runToken === item.token && runAgent === item.agent;
                          return <li key={item.request_id} className={`flex flex-wrap items-center gap-3 rounded-lg border p-3 ${active ? "border-primary bg-primary/5" : ""}`}>
                            <dl className="grid min-w-0 flex-1 basis-64 grid-cols-2 gap-2 text-sm [overflow-wrap:anywhere]">
                              <div><dt className="text-xs text-muted-foreground">Secret</dt><dd className="font-mono">{item.secret_name}</dd></div>
                              <div><dt className="text-xs text-muted-foreground">Agent</dt><dd>{item.agent}</dd></div>
                              <div className="col-span-2 flex flex-wrap gap-2 text-xs text-muted-foreground">
                                <dt>Request ID</dt><dd className="font-mono">{item.request_id}</dd>
                              </div>
                            </dl>
                            <div className="flex flex-wrap gap-2">
                              <Button size="sm" variant="ghost" onClick={() => setTokenInfo(item)}>More info</Button>
                              <Button size="sm" variant={active ? "default" : "outline"} aria-pressed={active}
                                data-testid={`run-select-${item.request_id}`}
                                onClick={() => {
                                  setRunToken(item.token ?? "");
                                  setRunAgent(item.agent);
                                  setRunError("");
                                  setRunResult("");
                                }}>{active ? "Selected" : "Select"}</Button>
                            </div>
                          </li>;
                        })}
                      </ul>
                    )}
                  </div>
                  <Separator />
                  <div className="grid gap-3">
                    <details><summary className="cursor-pointer">Advanced token path and agent</summary>
                    <div className="grid gap-2 sm:grid-cols-2">
                      <label className="grid gap-1 text-xs text-muted-foreground">
                        Token path
                        <Input
                          id="run-token"
                          data-testid="run-token"
                          autoComplete="off"
                          value={runToken}
                          onChange={(event) => setRunToken(event.target.value)}
                        />
                      </label>
                      <label className="grid gap-1 text-xs text-muted-foreground">
                        Agent
                        <Input
                          id="run-agent"
                          data-testid="run-agent"
                          autoComplete="off"
                          list="operator-local-agents"
                          placeholder="build"
                          value={runAgent}
                          onChange={(event) => setRunAgent(event.target.value)}
                        />
                        <datalist id="operator-local-agents">
                          {localAgentNames.map((name) => (
                            <option key={name} value={name} />
                          ))}
                        </datalist>
                      </label>
                    </div></details>
                    <label className="grid gap-1 text-xs text-muted-foreground">
                      Command and arguments (quotes supported)
                      <Input
                        id="run-cmd"
                        data-testid="run-cmd"
                        autoComplete="off"
                        value={runCommand}
                        onChange={(event) => setRunCommand(event.target.value)}
                      />
                    </label>
                    <div className="rounded-md border bg-muted/30 p-2 text-xs">
                      <span className="text-muted-foreground">Reviewed arguments: </span>
                      <span className="font-mono">
                        {splitCommand(runCommand).length === 0
                          ? "(none)"
                          : splitCommand(runCommand).map((arg) => JSON.stringify(arg)).join(" ")}
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        id="run-go"
                        data-testid="operator-run-go"
                        disabled={busy["run"] === true}
                        onClick={reviewRun}
                      >
                        <Play /> Review and run
                      </Button>
                    </div>
                    {runError && (
                      <p data-testid="run-error" role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-sm text-destructive">
                        {runError}
                      </p>
                    )}
                    {runResult && <div role="status" className="grid gap-2">
                      <p>{runResult.split("\n")[0]} · Output may contain secrets.</p>
                      <Button variant="outline" id="toggle-output" onClick={() => setOutputVisible(!outputVisible)}>
                        {outputVisible ? "Hide output" : "Show output"}
                      </Button>
                      {outputVisible && outputName && runResult.split(/\r?\n/).includes(outputName + "=") &&
                        <p role="status">{outputName} is empty. Check the shared version in Keyspout.</p>}
                      {outputVisible && <pre id="run-out" data-testid="run-out" className="whitespace-pre-wrap break-all rounded-md border p-3">{runResult}</pre>}
                    </div>}
                  </div>
                </CardContent>
              </Card>
            )}

            {view === "settings" && (
              <>
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <Settings className="size-4" /> Account and install
                    </CardTitle>
                    <CardDescription>
                      Read-only install and account status. There is no vault unlock or recovery control in this account.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-2 text-sm sm:grid-cols-2">
                    <div className="rounded-md border p-2">
                      <div className="text-xs text-muted-foreground">Account</div>
                      <div className="font-mono text-xs">{status?.operator_account ?? status?.account ?? "-"}</div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-xs text-muted-foreground">Keyspout account</div>
                      <div className="font-mono text-xs">{status?.keyspout_account ?? "-"}</div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-xs text-muted-foreground">OS-level binary</div>
                      <div className="break-all font-mono text-xs">{status?.trusted_binary ?? "-"}</div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-xs text-muted-foreground">Installed binary</div>
                      <div className="break-all font-mono text-xs">{status?.installed_bin ?? "not recorded"}</div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-xs text-muted-foreground">Configuration</div>
                      <div className="break-all font-mono text-xs">
                        {status?.config ?? "-"} {status?.configured ? "(present)" : "(not yet installed)"}
                      </div>
                    </div>
                    <div className="rounded-md border p-2">
                      <div className="text-xs text-muted-foreground">Protected vault</div>
                      <div className="break-all font-mono text-xs">{status?.vault_id ?? "-"}</div>
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      <CheckCircle2 className="size-4" /> UI preferences
                    </CardTitle>
                    <CardDescription>
                      {desktop ? "Operator saves this command in your account preferences. Use only nonsecret arguments." : "Local browser preferences only. No password, token or secret is stored."}
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-2 sm:max-w-md">
                    <label className="grid gap-1 text-xs text-muted-foreground">
                      Default command for Run
                      <Input
                        id="pref-command"
                        data-testid="operator-pref-command"
                        autoComplete="off"
                        value={prefCommand}
                        onChange={(event) => setPrefCommand(event.target.value)}
                      />
                    </label>
                    <div>
                      <Button data-testid="operator-pref-save" size="sm" onClick={() => void savePreference()}>
                        Save preference
                      </Button>
                      <Button variant="ghost" onClick={async () => {
                        try {
                          if (desktop) await api("/desktop/command",{value:""});
                          else localStorage.removeItem("keyspout.operator.defaultCommand");
                          setPrefCommand("");
                          setPrefMessage("Default command cleared.");
                        } catch { setPrefMessage(desktop ? "Could not clear the app preference." : "This browser blocked the change."); }
                      }}>Clear default</Button>
                    </div>
                    {prefMessage && (
                      <p data-testid="operator-pref-message" className="text-xs text-muted-foreground">
                        {prefMessage}
                      </p>
                    )}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle>Team</CardTitle>
                    <CardDescription>Team trust is not part of this release; the CLI explains why.</CardDescription>
                  </CardHeader>
                  <CardContent className="grid gap-3">
                    <div>
                      <Button id="team-go" data-testid="team-go" variant="outline" size="sm" disabled={busy["team"] === true} onClick={() => void doTeam()}>
                        Ask the CLI
                      </Button>
                    </div>
                    <OutcomeBox id="team-out" outcome={outcomes["team-out"] ?? null} />
                  </CardContent>
                </Card>
              </>
            )}
          </div>
        </main>
      </div>

      <Dialog open={tokenInfo !== null} onOpenChange={open => { if (!open) setTokenInfo(null); }}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>Token details</DialogTitle>
            <DialogDescription>Fetched for this Operator account. The use count is the approved limit.</DialogDescription>
          </DialogHeader>
          {tokenInfo && <RequestDetails selected={tokenInfo} />}
          <DialogFooter><Button variant="outline" onClick={() => setTokenInfo(null)}>Close details</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={newRequestOpen}
        onOpenChange={(open) => {
          if (!open) {
            setNewRequestOpen(false);
            setNewRequestError("");
          }
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>New signed request</DialogTitle>
            <DialogDescription>
              Check who needs access and for how long. Keyspout must approve the request before you can fetch a token.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <label className="grid gap-1 text-xs text-muted-foreground">
              Secret name
              <Input
                id="req-name"
                data-testid="req-name"
                autoComplete="off"
                list={desktop ? undefined : "operator-public-secrets"}
                placeholder="DATABASE_URL"
                value={newSecret}
                onChange={(event) => setNewSecret(event.target.value)}
              />
              <datalist id="operator-public-secrets">
                {secrets.map((name) => (
                  <option key={name} value={name} />
                ))}
              </datalist>
            </label>
            {/* WebKit can leave the native datalist above the next screen after signing. */}
            {desktop && newSecret && (
              <div className="flex flex-wrap gap-2">
                {secrets.filter(name => name !== newSecret && name.toLowerCase().includes(newSecret.toLowerCase()))
                  .slice(0, 5).map(name => (
                    <Button key={name} type="button" size="sm" variant="outline"
                      className="h-auto whitespace-normal break-all" onClick={() => setNewSecret(name)}>
                      {name}
                    </Button>
                  ))}
              </div>
            )}
            <label className="grid gap-1 text-xs text-muted-foreground">
              Agent
              <select id="req-agent" data-testid="req-agent"
                className="h-9 w-full rounded-md border bg-background px-3 text-sm text-foreground focus:ring-2 focus:ring-primary"
                value={localAgentNames.includes(newAgent) ? newAgent : ""}
                disabled={!localAgentNames.length}
                onChange={event => { setNewAgent(event.target.value); setNewRequestError(""); }}>
                <option disabled value="">{localAgentNames.length ? "Choose an agent" : "No approved agents"}</option>
                {localAgentNames.map(name => <option key={name} value={name}>{name}</option>)}
              </select>
            </label>
            <div className="grid gap-2 sm:grid-cols-2">
              <label className="grid gap-1 text-xs text-muted-foreground">
                Expires after
                <Input
                  id="req-duration"
                  data-testid="req-duration"
                  autoComplete="off"
                  value={newDuration}
                  onChange={(event) => setNewDuration(event.target.value)}
                />
              </label>
              <label className="grid gap-1 text-xs text-muted-foreground">
                Uses
                <Input
                  id="req-uses"
                  data-testid="req-uses"
                  type="number"
                  min="1"
                  value={newUses}
                  onChange={(event) => setNewUses(event.target.value)}
                />
              </label>
            </div>
            {newRequestError && (
              <p data-testid="new-request-error" role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive">
                {newRequestError}
              </p>
            )}
          </div>
          {!localAgentNames.length && <p role="alert">Enroll an agent and ask Keyspout to approve it first.</p>}
          <p className="next-action">{newSecret || "Choose a secret"} → {newAgent || "Choose an agent"} · {newDuration} · {newUses} {newUses === "1" ? "use" : "uses"}</p>
          <DialogFooter>
            <Button
              variant="ghost"
              onClick={() => {
                setNewRequestOpen(false);
                setNewRequestError("");
              }}
            >
              Cancel
            </Button>
            <Button
              id="req-go"
              data-testid="req-go"
              disabled={!localAgentNames.includes(newAgent) || !newSecret.trim() || !newDuration.trim() || !/^[1-9]\d*$/.test(newUses) || busy["new-request"] === true}
              onClick={() => void createRequest()}
            >
              Sign request
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={enrollOpen}
        onOpenChange={(open) => {
          if (!open) {
            setEnrollOpen(false);
            setEnrollError("");
          }
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Enroll agent {enrollAgent}?</DialogTitle>
            <DialogDescription>
              Creates agent-held private keys in this Operator home and publishes only the public enrollment request. Private keys never leave this account.
            </DialogDescription>
          </DialogHeader>
          {enrollError && (
            <p role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive">
              {enrollError}
            </p>
          )}
          <DialogFooter>
            <Button variant="ghost" onClick={() => setEnrollOpen(false)}>
              Cancel
            </Button>
            <Button
              data-testid="enroll-confirm"
              disabled={busy["enroll"] === true}
              onClick={() => void confirmEnroll()}
            >
              Enroll agent
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={fetchTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setFetchTarget(null);
            setFetchError("");
          }
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Fetch approved token for {fetchTarget?.request_id}?</DialogTitle>
            <DialogDescription>
              Verifies the signed decision and token binding, then copies the token into the agent private directory for {fetchTarget?.agent}. Nothing else is fetched.
            </DialogDescription>
          </DialogHeader>
          {fetchTarget && (
            <dl className="grid gap-2 text-sm">
              <div>
                <span className="text-muted-foreground">Secret: </span>
                <span className="font-mono">{fetchTarget.secret_name}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Agent: </span>
                <span className="font-mono">{fetchTarget.agent}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Share reference: </span>
                <span className="break-all font-mono text-xs">{fetchTarget.share_ref ?? "-"}</span>
              </div>
              <div>
                <span className="text-muted-foreground">Expires: </span>
                {fmtTime(fetchTarget.expires_at)}; uses {fetchTarget.uses ?? "-"}
              </div>
            </dl>
          )}
          {fetchError && (
            <p data-testid="fetch-error" role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive">
              {fetchError}
            </p>
          )}
          <DialogFooter>
            <Button variant="ghost" onClick={() => setFetchTarget(null)}>
              Cancel
            </Button>
            <Button
              data-testid="fetch-confirm"
              disabled={busy["fetch"] === true}
              onClick={() => void confirmFetch()}
            >
              Fetch approved token
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={runConfirmOpen}
        onOpenChange={(open) => {
          if (!open) setRunConfirmOpen(false);
        }}
      >
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>Run command with this token?</DialogTitle>
            <DialogDescription>
              The shared value is placed only in the child environment. The use counter is best effort; a copied token and private key can bypass it.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-2 text-sm">
            <div>
              <span className="text-muted-foreground">Agent: </span>
              <span className="font-mono">{runAgent.trim()}</span>
            </div>
            <div>
              <span className="text-muted-foreground">Token: </span>
              <span className="break-all font-mono text-xs">{runToken.trim()}</span>
            </div>
            <div className="rounded-md border p-2">
              <div className="text-xs text-muted-foreground">Exact command and arguments</div>
              <pre className="mt-1 whitespace-pre-wrap break-all font-mono text-xs">
                {splitCommand(runCommand).map((arg) => JSON.stringify(arg)).join(" ")}
              </pre>
            </div>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setRunConfirmOpen(false)}>
              Cancel
            </Button>
            <Button data-testid="run-confirm" disabled={busy["run"] === true} onClick={() => void confirmRun()}>
              Run command
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
