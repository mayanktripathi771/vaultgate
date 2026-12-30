import { useState } from "react";
import { ShieldIcon } from "../components/Icons";

interface Props {
  onDevLogin: (email: string, name: string) => Promise<void>;
  onEnterDemo: () => void;
}

export function LoginPage({ onDevLogin, onEnterDemo }: Props) {
  const [email, setEmail] = useState("mayank@example.com");
  const [name, setName] = useState("Mayank");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      await onDevLogin(email, name);
    } catch (err) {
      setError(
        err instanceof Error
          ? `${err.message}. Start the backend with "make up", or use Preview Mode below.`
          : "Unable to reach VaultGate API."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="center-shell">
      <section className="auth-card">
        <div className="brand">
          <span className="brand-mark">
            <ShieldIcon size={18} />
          </span>
          <span>VaultGate</span>
        </div>

        <h1>Zero-trust file sharing</h1>
        <p>
          Presigned S3 uploads, automated Python DLP scanning, TTL expiry, and immutable audit logs.
        </p>

        <form className="stack" onSubmit={handleSubmit}>
          <div className="field">
            <label htmlFor="login-email">Work email</label>
            <input
              id="login-email"
              className="input"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="login-name">Display name</label>
            <input
              id="login-name"
              className="input"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>

          {error && <div className="alert alert-error">{error}</div>}

          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading ? "Signing in..." : "Sign in (Local Dev JWT)"}
          </button>
        </form>

        <div className="divider">or</div>

        <button type="button" className="btn btn-secondary" style={{ width: "100%" }} onClick={onEnterDemo}>
          Preview UI (Offline Demo Data)
        </button>

        <p className="dim" style={{ fontSize: 12, marginTop: 18, marginBottom: 0 }}>
          OIDC SSO ready — configure <span className="mono">OIDC_ISSUER_URL</span> &amp;{" "}
          <span className="mono">OIDC_CLIENT_ID</span> in production to disable dev login.
        </p>
      </section>
    </main>
  );
}
