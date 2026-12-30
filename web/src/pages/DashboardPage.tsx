import { useEffect, useMemo, useState } from "react";
import {
  listAudit,
  listShares,
  revokeShare,
  subscribeShareEvents,
  uploadAndCreateShare,
} from "../api/client";
import { DEMO_AUDITS, DEMO_SHARES } from "../api/demo";
import { CopyIcon, LockIcon, ShieldIcon, TrashIcon, UploadIcon } from "../components/Icons";
import { NewShareModal } from "../components/NewShareModal";
import { SeverityBadge, StatusBadge } from "../components/StatusBadge";
import type { AuditEvent, CreateSharePayload, Principal, Share, ShareStatus } from "../types";

interface Props {
  user: Principal;
  demoMode: boolean;
  onLogout: () => void;
  onOpenPublic: (shareId: string) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatExpiry(epoch: number): string {
  const diffSec = epoch - Math.floor(Date.now() / 1000);
  if (diffSec <= 0) return "Expired";
  const hours = Math.floor(diffSec / 3600);
  if (hours >= 24) return `${Math.floor(hours / 24)}d left`;
  if (hours >= 1) return `${hours}h left`;
  return `${Math.max(1, Math.floor(diffSec / 60))}m left`;
}

export function DashboardPage({ user, demoMode, onLogout, onOpenPublic }: Props) {
  const [shares, setShares] = useState<Share[]>(demoMode ? DEMO_SHARES : []);
  const [selectedId, setSelectedId] = useState<string | null>(
    demoMode ? DEMO_SHARES[0]?.share_id ?? null : null
  );
  const [audits, setAudits] = useState<AuditEvent[]>([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"ALL" | ShareStatus>("ALL");
  const [modalOpen, setModalOpen] = useState(false);
  const [toast, setToast] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(!demoMode);

  useEffect(() => {
    if (demoMode) return;
    let active = true;
    setLoading(true);
    listShares()
      .then((rows) => {
        if (!active) return;
        setShares(rows);
        if (rows.length > 0 && !selectedId) {
          setSelectedId(rows[0].share_id);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load shares");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [demoMode]);

  const selected = useMemo(
    () => shares.find((s) => s.share_id === selectedId) ?? null,
    [shares, selectedId]
  );

  // Fetch audit trail when selection changes.
  useEffect(() => {
    if (!selectedId) {
      setAudits([]);
      return;
    }
    if (demoMode) {
      setAudits(DEMO_AUDITS[selectedId] ?? []);
      return;
    }
    listAudit(selectedId)
      .then(setAudits)
      .catch(() => setAudits([]));
  }, [selectedId, selected?.status, demoMode]);

  // Live SSE updates while selected share is being scanned by the Python worker.
  useEffect(() => {
    if (demoMode || !selected || selected.status !== "SCANNING") return;
    return subscribeShareEvents(selected.share_id, (updated) => {
      setShares((prev) => prev.map((row) => (row.share_id === updated.share_id ? updated : row)));
    });
  }, [demoMode, selected?.share_id, selected?.status]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return shares.filter((s) => {
      if (statusFilter !== "ALL" && s.status !== statusFilter) return false;
      if (!q) return true;
      return s.file_name.toLowerCase().includes(q) || s.share_id.toLowerCase().includes(q);
    });
  }, [shares, search, statusFilter]);

  const stats = useMemo(
    () => ({
      total: shares.length,
      ready: shares.filter((s) => s.status === "READY").length,
      quarantined: shares.filter((s) => s.status === "QUARANTINED").length,
      downloads: shares.reduce((acc, s) => acc + s.download_count, 0),
    }),
    [shares]
  );

  function showToast(message: string) {
    setToast(message);
    window.setTimeout(() => setToast(""), 2400);
  }

  async function handleCreateShare(payload: CreateSharePayload) {
    if (demoMode) {
      const id = `vg_${Math.random().toString(16).slice(2, 10)}`;
      const fake: Share = {
        share_id: id,
        owner_id: user.sub,
        file_name: payload.file.name,
        content_type: payload.file.type || "application/octet-stream",
        size_bytes: payload.file.size,
        s3_key: `uploads/${id}/${payload.file.name}`,
        status: "READY",
        policy: { max_downloads: payload.max_downloads, dlp_action: payload.dlp_action },
        download_count: 0,
        has_password: payload.password.trim().length > 0,
        created_at: new Date().toISOString(),
        scanned_at: new Date().toISOString(),
        expires_at: Math.floor(Date.now() / 1000) + payload.ttl_seconds,
        dlp_summary: {
          highest_severity: "NONE",
          total_findings: 0,
          truncated: false,
          binary_skipped: false,
          findings: [],
        },
      };
      setShares((prev) => [fake, ...prev]);
      setSelectedId(id);
      showToast("Simulated upload in Demo Mode");
      return;
    }

    const created = await uploadAndCreateShare(payload);
    setShares((prev) => [created, ...prev]);
    setSelectedId(created.share_id);
    showToast("Uploaded & queued for DLP scanning");
  }

  async function handleRevoke(shareId: string) {
    if (demoMode) {
      setShares((prev) =>
        prev.map((row) => (row.share_id === shareId ? { ...row, status: "REVOKED" } : row))
      );
      showToast("Share revoked (Demo Mode)");
      return;
    }
    await revokeShare(shareId);
    setShares((prev) =>
      prev.map((row) => (row.share_id === shareId ? { ...row, status: "REVOKED" } : row))
    );
    showToast("Share revoked & object deleted");
  }

  async function handleCopyLink(shareId: string) {
    const link = `${window.location.origin}/s/${shareId}`;
    await navigator.clipboard?.writeText(link).catch(() => {});
    showToast(`Copied ${link}`);
  }

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark">
            <ShieldIcon size={18} />
          </span>
          <span>VaultGate</span>
        </div>
        <div className="topbar-right">
          {demoMode && <span className="demo-chip">Offline Demo Data</span>}
          <span className="muted" style={{ fontSize: 13 }}>
            {user.email}
          </span>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onLogout}>
            Sign out
          </button>
        </div>
      </header>

      <main className="container">
        <div className="page-head">
          <div>
            <h1>Share Console</h1>
            <p className="muted" style={{ margin: 0 }}>
              Monitor expiring links, redacted DLP verdicts, and recipient audit trails.
            </p>
          </div>
          <button type="button" className="btn btn-primary" onClick={() => setModalOpen(true)}>
            <UploadIcon size={16} /> New Share
          </button>
        </div>

        {toast && (
          <div className="alert alert-success" style={{ marginBottom: 16 }}>
            {toast}
          </div>
        )}
        {error && (
          <div className="alert alert-error" style={{ marginBottom: 16 }}>
            {error}
          </div>
        )}

        <section className="stats-grid" aria-label="Share metrics">
          <div className="stat-card">
            <div className="stat-label">Total Shares</div>
            <div className="stat-value">{stats.total}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Active &amp; Verified</div>
            <div className="stat-value" style={{ color: "var(--emerald)" }}>
              {stats.ready}
            </div>
          </div>
          <div className="stat-card">
            <div className="stat-label">DLP Quarantined</div>
            <div className="stat-value" style={{ color: "var(--rose)" }}>
              {stats.quarantined}
            </div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Granted Downloads</div>
            <div className="stat-value" style={{ color: "var(--accent)" }}>
              {stats.downloads}
            </div>
          </div>
        </section>

        <section className="workspace-grid">
          <div className="panel">
            <div className="panel-head">
              <h2>Shares ({filtered.length})</h2>
            </div>
            <div className="toolbar">
              <input
                className="input"
                type="search"
                placeholder="Search filename or share ID..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <select
                className="select"
                aria-label="Filter by status"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as "ALL" | ShareStatus)}
              >
                <option value="ALL">All statuses</option>
                <option value="READY">Ready</option>
                <option value="SCANNING">Scanning</option>
                <option value="QUARANTINED">Quarantined</option>
                <option value="REVOKED">Revoked</option>
                <option value="EXPIRED">Expired</option>
              </select>
            </div>

            {loading ? (
              <div className="empty-state">Loading shares...</div>
            ) : filtered.length === 0 ? (
              <div className="empty-state">
                No shares match your filter. Click <strong>New Share</strong> to upload one.
              </div>
            ) : (
              <div className="share-list">
                {filtered.map((share) => (
                  <button
                    key={share.share_id}
                    type="button"
                    className={`share-row ${share.share_id === selectedId ? "selected" : ""}`}
                    onClick={() => setSelectedId(share.share_id)}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div className="share-title">{share.file_name}</div>
                      <div className="share-meta">
                        <span className="mono">{share.share_id}</span>
                        <span>{formatBytes(share.size_bytes)}</span>
                        <span>{formatExpiry(share.expires_at)}</span>
                        {share.has_password && (
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                            <LockIcon size={12} /> Protected
                          </span>
                        )}
                      </div>
                    </div>
                    <StatusBadge status={share.status} />
                  </button>
                ))}
              </div>
            )}
          </div>

          <aside className="panel" aria-label="Share inspector">
            <div className="panel-head">
              <h2>Inspector &amp; Audit Log</h2>
              {selected && <StatusBadge status={selected.status} />}
            </div>

            {!selected ? (
              <div className="empty-state">Select a share to inspect DLP findings and audit logs.</div>
            ) : (
              <div className="detail-body">
                <div>
                  <h3 style={{ margin: "0 0 4px", fontSize: 16 }}>{selected.file_name}</h3>
                  <div className="mono dim" style={{ fontSize: 12 }}>
                    {selected.share_id}
                  </div>
                </div>

                <div className="actions-row">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => handleCopyLink(selected.share_id)}
                  >
                    <CopyIcon /> Copy link
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => onOpenPublic(selected.share_id)}
                  >
                    Open recipient view
                  </button>
                  {selected.status !== "REVOKED" && (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() => handleRevoke(selected.share_id)}
                    >
                      <TrashIcon /> Revoke
                    </button>
                  )}
                </div>

                <div className="kv-grid">
                  <div className="kv">
                    <div className="kv-label">Downloads</div>
                    <div className="kv-value">
                      {selected.download_count} /{" "}
                      {selected.policy.max_downloads === 0 ? "∞" : selected.policy.max_downloads}
                    </div>
                  </div>
                  <div className="kv">
                    <div className="kv-label">DLP Policy</div>
                    <div className="kv-value">{selected.policy.dlp_action.toUpperCase()}</div>
                  </div>
                  <div className="kv">
                    <div className="kv-label">Expires</div>
                    <div className="kv-value">{formatExpiry(selected.expires_at)}</div>
                  </div>
                  <div className="kv">
                    <div className="kv-label">Access</div>
                    <div className="kv-value">{selected.has_password ? "Passphrase required" : "Link only"}</div>
                  </div>
                </div>

                <div>
                  <h4 className="section-title">DLP Scan Verdict (Redacted)</h4>
                  {!selected.dlp_summary ? (
                    <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                      Waiting for Python DLP worker result...
                    </p>
                  ) : selected.dlp_summary.findings.length === 0 ? (
                    <div className="alert alert-success">
                      {selected.dlp_summary.binary_skipped
                        ? "Binary object skipped safely — no secret patterns detected."
                        : "Clean scan — no secrets or PII detected."}
                    </div>
                  ) : (
                    selected.dlp_summary.findings.map((finding, idx) => (
                      <div key={`${finding.rule_id}-${finding.line_number}-${idx}`} className="finding-card">
                        <div className="finding-head">
                          <strong style={{ fontSize: 13 }}>{finding.title}</strong>
                          <SeverityBadge severity={finding.severity} />
                        </div>
                        <div className="dim" style={{ fontSize: 12 }}>
                          <span className="mono">{finding.rule_id}</span> · line {finding.line_number}
                          {finding.entropy !== undefined ? ` · entropy ${finding.entropy}` : ""}
                        </div>
                        <div className="finding-snippet">{finding.snippet}</div>
                      </div>
                    ))
                  )}
                </div>

                <div>
                  <h4 className="section-title">Immutable Audit Log</h4>
                  {audits.length === 0 ? (
                    <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                      No audit events recorded yet.
                    </p>
                  ) : (
                    <div className="timeline">
                      {audits.map((ev) => {
                        const dotCls =
                          ev.outcome === "BLOCKED" || ev.outcome === "UNAUTHORIZED"
                            ? "blocked"
                            : ev.outcome === "WARN"
                              ? "warn"
                              : ev.outcome === "CLEAN" || ev.outcome === "OK"
                                ? "clean"
                                : "";
                        return (
                          <div key={ev.event_id} className="timeline-item">
                            <span className={`timeline-dot ${dotCls}`} />
                            <div>
                              <div>
                                <strong>{ev.event_type}</strong>{" "}
                                <span className="dim">({ev.outcome})</span>
                              </div>
                              <div className="muted">{ev.details}</div>
                              <div className="dim mono" style={{ fontSize: 11 }}>
                                {ev.actor} · {new Date(ev.timestamp).toLocaleString()}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}
          </aside>
        </section>
      </main>

      <NewShareModal open={modalOpen} onClose={() => setModalOpen(false)} onSubmit={handleCreateShare} />
    </>
  );
}
