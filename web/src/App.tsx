import { useEffect, useState } from "react";
import { devLogin, fetchMe, getStoredToken, setStoredToken } from "./api/client";
import { DEMO_USER } from "./api/demo";
import { DashboardPage } from "./pages/DashboardPage";
import { LoginPage } from "./pages/LoginPage";
import { PublicDownloadPage } from "./pages/PublicDownloadPage";
import type { Principal } from "./types";

function parseShareRoute(pathname: string): string | null {
  const match = /^\/s\/([A-Za-z0-9_-]+)\/?$/.exec(pathname);
  return match ? match[1] : null;
}

export function App() {
  const [pathname, setPathname] = useState(window.location.pathname);
  const [user, setUser] = useState<Principal | null>(null);
  const [demoMode, setDemoMode] = useState(false);
  const [checking, setChecking] = useState(Boolean(getStoredToken()));

  useEffect(() => {
    const onPop = () => setPathname(window.location.pathname);
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setChecking(false);
      return;
    }
    fetchMe()
      .then((me) => setUser(me))
      .catch(() => setStoredToken(null))
      .finally(() => setChecking(false));
  }, []);

  function navigate(nextPath: string) {
    window.history.pushState({}, "", nextPath);
    setPathname(nextPath);
  }

  async function handleDevLogin(email: string, name: string) {
    const res = await devLogin(email, name);
    setStoredToken(res.token);
    setDemoMode(false);
    setUser(res.user);
  }

  function handleEnterDemo() {
    setStoredToken(null);
    setDemoMode(true);
    setUser(DEMO_USER);
  }

  function handleLogout() {
    setStoredToken(null);
    setDemoMode(false);
    setUser(null);
    navigate("/");
  }

  const publicShareId = parseShareRoute(pathname);
  if (publicShareId) {
    return (
      <PublicDownloadPage
        shareId={publicShareId}
        demoMode={demoMode}
        onBack={() => navigate("/")}
      />
    );
  }

  if (checking) {
    return (
      <main className="center-shell">
        <p className="muted">Restoring session...</p>
      </main>
    );
  }

  if (!user) {
    return <LoginPage onDevLogin={handleDevLogin} onEnterDemo={handleEnterDemo} />;
  }

  return (
    <DashboardPage
      user={user}
      demoMode={demoMode}
      onLogout={handleLogout}
      onOpenPublic={(id) => navigate(`/s/${id}`)}
    />
  );
}
