import { useEffect, useRef, useState } from "react";
import type { CreateSharePayload, DLPAction } from "../types";
import { UploadIcon } from "./Icons";

interface Props {
  open: boolean;
  onClose: () => void;
  onSubmit: (payload: CreateSharePayload) => Promise<void>;
}

const TTL_OPTIONS = [
  { label: "1 hour", value: 3600 },
  { label: "24 hours", value: 86_400 },
  { label: "7 days", value: 7 * 86_400 },
];

export function NewShareModal({ open, onClose, onSubmit }: Props) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [ttlSeconds, setTtlSeconds] = useState(86_400);
  const [maxDownloads, setMaxDownloads] = useState(5);
  const [dlpAction, setDlpAction] = useState<DLPAction>("block");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  function reset() {
    setFile(null);
    setPassword("");
    setError("");
    setMaxDownloads(5);
    setTtlSeconds(86_400);
    setDlpAction("block");
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) {
      setError("Select a file to upload.");
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await onSubmit({
        file,
        ttl_seconds: ttlSeconds,
        max_downloads: maxDownloads,
        dlp_action: dlpAction,
        password,
      });
      reset();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <dialog
      ref={dialogRef}
      className="modal"
      aria-labelledby="new-share-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
    >
      <div className="panel-head">
        <h2 id="new-share-title">Create Secure Share</h2>
        <button type="button" className="btn btn-ghost btn-sm" onClick={onClose}>
          Close
        </button>
      </div>

      <form className="modal-body stack" onSubmit={handleSubmit}>
        <div
          role="button"
          tabIndex={0}
          className={`dropzone ${dragging ? "dragging" : ""}`}
          onClick={() => fileInputRef.current?.click()}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            const dropped = e.dataTransfer.files?.[0];
            if (dropped) setFile(dropped);
          }}
        >
          <UploadIcon size={22} />
          {file ? (
            <>
              <strong>{file.name}</strong>
              <span className="dim">{(file.size / 1024).toFixed(1)} KB — click to replace</span>
            </>
          ) : (
            <>
              <strong>Drop a file here or click to browse</strong>
              <span className="dim">Uploaded directly to S3 via presigned URL &amp; scanned by DLP worker</span>
            </>
          )}
          <input
            ref={fileInputRef}
            type="file"
            hidden
            onChange={(e) => {
              const chosen = e.target.files?.[0];
              if (chosen) setFile(chosen);
            }}
          />
        </div>

        <div className="row-2">
          <div className="field">
            <label htmlFor="share-ttl">Expiration (TTL)</label>
            <select
              id="share-ttl"
              className="select"
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(Number(e.target.value))}
            >
              {TTL_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="share-max-dl">Max Downloads (0 = unlimited)</label>
            <input
              id="share-max-dl"
              className="input"
              type="number"
              min={0}
              max={1000}
              value={maxDownloads}
              onChange={(e) => setMaxDownloads(Number(e.target.value))}
            />
          </div>
        </div>

        <div className="row-2">
          <div className="field">
            <label htmlFor="share-dlp">DLP Enforcement</label>
            <select
              id="share-dlp"
              className="select"
              value={dlpAction}
              onChange={(e) => setDlpAction(e.target.value as DLPAction)}
            >
              <option value="block">Block &amp; quarantine secrets</option>
              <option value="warn">Allow with warning banner</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="share-password">Password (optional)</label>
            <input
              id="share-password"
              className="input"
              type="password"
              placeholder="Require passphrase"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
        </div>

        {error && <div className="alert alert-error">{error}</div>}

        <div className="actions-row" style={{ justifyContent: "flex-end", marginTop: 4 }}>
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? "Uploading & enqueueing scan..." : "Upload & Scan"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
