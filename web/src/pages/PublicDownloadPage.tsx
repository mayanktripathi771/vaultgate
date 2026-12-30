import { useEffect, useState } from "react";
import { fetchPublicMeta, requestPublicDownload } from "../api/client";
import { DEMO_SHARES } from "../api/demo";
import { ShieldIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import type { PublicShareView } from "../types";

interface Props {
  shareId: string;
  demoMode: boolean;
  onBack: () => void;
}

export function PublicDownloadPage({ shareId, demoMode, onBack }: Props) {
  const [meta, setMeta] = useState<PublicShareView | null>(null);
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    setLoading(true);
    setError("");
    if (demoMode) {
      const found = DEMO_SHARES.find((s) => s.share_id === shareId);
      if (!found) {
        setError("Share not found in demo dataset.");
      } else {
        setMeta({
          share_id: found.share_id,
          file_name: found.file_name,
          content_type: found.content_type,
          size_bytes: found.size_bytes,
          status: found.status,
          requires_password: found.has_password,
          downloads_remaining:
            found.policy.max_downloads === 0
              ? -1
              : Math.max(0, found.policy.max_downloads - found.download_count),
          highest_severity: found.dlp_summary?.highest_severity,
          dlp_action: found.policy.dlp_action,
          expires_at: found.expires_at,
        });
      }
      setLoading(false);
      return;
    }

    fetchPublicMeta(shareId)
      .then(setMeta)
      .catch((err) => setError(err instanceof Error ? err.message : "Share not found"))
      .finally(() => setLoading(false));
  }, [shareId, demoMode]);

  async function handleDownload(e: React.FormEvent) {
    e.preventDefault();
    if (!meta) return;
    if (demoMode) {
      setNotice("Demo preview: in production, a short-lived presigned S3 GET URL is issued here.");
      return;
    }

    setDownloading(true);
    setError("");
    try {
      const res = await requestPublicDownload(shareId, password);
      window.location.assign(res.download_url);
      setMeta((prev) =>
        prev ? { ...prev, downloads_remaining: res.downloads_remaining } : prev
      );
      setNotice(`Download started for ${res.file_name}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Download denied");
    } finally {
      setDownloading(false);
    }
  }

  const unavailable = meta && meta.status !== "READY";

  return (
    <main className="center-shell">
      <section className="auth-card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div className="brand">
            <span className="brand-mark">
              <ShieldIcon size={18} />
            </span>
            <span>VaultGate</span>
          </div>
          {meta && <StatusBadge status={meta.status} />}
        </div>

        {loading ? (
          <p style={{ marginTop: 24 }}>Verifying share policy...</p>
        ) : !meta ? (
          <>
            <h1>Link unavailable</h1>
            <p>{error || "This share link does not exist or has expired."}</p>
          </>
        ) : (
          <form className="stack" onSubmit={handleDownload} style={{ marginTop: 18 }}>
            <div>
              <h1 style={{ marginTop: 0 }}>{meta.file_name}</h1>
              <p style={{ marginBottom: 0 }}>
                <span className="mono">{meta.share_id}</span> ·{" "}
                {(meta.size_bytes / 1024).toFixed(1)} KB ·{" "}
                {meta.downloads_remaining < 0
                  ? "Unlimited downloads"
                  : `${meta.downloads_remaining} download(s) remaining`}
              </p>
            </div>

            {meta.status === "QUARANTINED" && (
              <div className="alert alert-error">
                Blocked by VaultGate DLP policy. Automated scanning detected sensitive credentials
                ({meta.highest_severity}).
              </div>
            )}

            {meta.status === "READY" &&
              (meta.highest_severity === "HIGH" || meta.highest_severity === "CRITICAL") && (
                <div className="alert alert-warn">
                  Warning: DLP scanner flagged {meta.highest_severity} findings, but the sender
                  enabled warn-only mode.
                </div>
              )}

            {meta.status === "READY" && meta.requires_password && (
              <div className="field">
                <label htmlFor="dl-pass">Share passphrase</label>
                <input
                  id="dl-pass"
                  className="input"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
            )}

            {error && <div className="alert alert-error">{error}</div>}
            {notice && <div className="alert alert-success">{notice}</div>}

            <button
              type="submit"
              className="btn btn-primary"
              disabled={Boolean(unavailable) || downloading}
            >
              {unavailable
                ? `Unavailable (${meta.status})`
                : downloading
                  ? "Authorizing..."
                  : "Download securely"}
            </button>
          </form>
        )}

        <button
          type="button"
          className="btn btn-ghost btn-sm"
          style={{ marginTop: 16, width: "100%" }}
          onClick={onBack}
        >
          ← Back to Share Console
        </button>
      </section>
    </main>
  );
}
