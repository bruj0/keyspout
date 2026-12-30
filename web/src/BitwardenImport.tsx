import { desktop } from "./api";
import { useRef, useState } from "react";
import type { Answer } from "./api";
import { Button } from "@/components/ui/button";

interface Props {
  protectedVault?: boolean;
  busy: boolean;
  prepare: () => void;
  submit: () => Promise<Answer | null>;
  viewSecrets: () => void;
}

/** The CLI imports all logins in one call. Only confirmation can start that call. */
export function BitwardenImport({ protectedVault, busy, prepare, submit, viewSecrets }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [result, setResult] = useState<Answer["document"]>(null);
  const [failed, setFailed] = useState(false);
  const vault = protectedVault ? "Protected" : "Personal";

  async function commit() {
    if (!dialog.current?.open || busy) return;
    dialog.current.close();
    const answer = await submit();
    if (answer?.ok && answer.document) setResult(answer.document);
    else setFailed(true);
  }

  return <section className="grid gap-3 rounded-lg border p-4 text-sm">
    <h3 className="font-semibold">Bitwarden · {vault} vault</h3>
    {result ? <div role="status" className="grid gap-3">
      <h4>Bitwarden import complete</h4>
      <div className="grid gap-3 sm:grid-cols-3">
        {["imported", "unchanged", "skipped"].map(key =>
          <div className="rounded border-l-2 border-primary bg-muted p-3" key={key}>{String(result[key] ?? "Unknown")} {key}</div>)}
      </div>
      <p>Keyspout skips items without a login password.</p>
      <details><summary>Processed names including unchanged items</summary>
        <ul>{Array.isArray(result.names) && result.names.map(name => <li key={name}>{String(name)}</li>)}</ul>
      </details>
      <div className="flex flex-wrap gap-2">
        <Button onClick={viewSecrets}>View secrets</Button>
        <Button id="import-again-bw" variant="outline" onClick={() => {setResult(null); prepare();}}>Import another</Button>
      </div>
    </div> : <>
      <p>{desktop && protectedVault ? "Unlock the trusted bw CLI for the keyspout account. Enter its session in the secure macOS prompt when importing." : <>{protectedVault ? "Use a verified bw executable that the Operator cannot modify. Unlock Bitwarden as the Keyspout account." :
        "Install the Bitwarden CLI on your PATH. Unlock Bitwarden in your terminal. Keep the output of bw unlock --raw private."} Start ksp ui with BW_SESSION in its environment. Keep the session in your terminal.</>}</p>
      {failed && <p role="alert">Check Secrets for partial writes before retrying. Check the CLI and unlock the session before restarting the UI.</p>}
      <Button className="justify-self-start" id="import-bw-go" data-testid="import-bw-go" disabled={busy}
        onClick={() => {prepare(); setFailed(false); dialog.current?.showModal();}}>
        {busy ? "Importing…" : "Import from Bitwarden"}
      </Button>
    </>}
    <dialog ref={dialog} aria-labelledby="bw-title" className="m-auto w-96 max-w-[94vw] rounded-xl border bg-card p-6 text-foreground backdrop:bg-black/70">
      <h2 id="bw-title" className="text-lg font-semibold">Import all login passwords?</h2>
      <p className="my-3">Bitwarden → {vault} vault. This copies all available login passwords. Bitwarden keeps the originals. Changed passwords create new versions. Items without passwords are skipped.</p>
      <p>There is no item preview or selection. {protectedVault && "The Operator can see the secret names."}</p>
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <Button variant="outline" onClick={() => dialog.current?.close()}>Cancel</Button>
        <Button id="bw-confirm" disabled={busy} onClick={() => void commit()}>Import passwords</Button>
      </div>
    </dialog>
  </section>;
}
