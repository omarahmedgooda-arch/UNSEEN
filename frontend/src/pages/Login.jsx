import { useEffect, useState } from "react";
import { api } from "../api.js";

// Sign in with Google (main way). Username + password is a fallback for offline lab demos; the server can turn it off.
export default function Login({ onLogin, pending }) {
  const [health, setHealth] = useState(null);
  const [showPw, setShowPw] = useState(false);
  const [signup, setSignup] = useState(false);          // "Create account" instead of "Sign in"
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(new URLSearchParams(window.location.search).get("login_error") || "");

  useEffect(() => { api("/api/health").then((h) => { setHealth(h); if (!h.google_login) setShowPw(true); }); }, []);

  const creating = health?.setup_needed || signup;

  async function submit(e) {
    e.preventDefault();
    setError("");
    try {
      if (creating) await api("/api/auth/register", { method: "POST", body: { username, password } });
      await api("/api/auth/login", { method: "POST", body: { username, password } });
      onLogin(await api("/api/auth/me"));
    } catch (err) { setError(err.message); }
  }
  if (!health) return null;

  return (
    <div className="login">
      <div className="glow" style={{ top: "-10%" }} />
      <div className="card">
        <a href="/" className="wm">UNSEEN</a>
        {pending && <p style={{ margin: "0 0 4px" }}>One step before we scan <b className="mono">{pending}</b></p>}
        <p className="t3" style={{ margin: 0 }}>{health.setup_needed ? "First sign-in becomes the admin." : health.google_login ? "Sign in or create a free account with Google. Your scans stay private to you."
          : signup ? "Create a free account. Your scans stay private to you." : "Sign in to see your scans."}</p>
        {health.google_login && (
          <a className="btn gbtn" href="/api/auth/google/start">
            <svg width="18" height="18" viewBox="0 0 48 48"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/></svg>
            Continue with Google
          </a>
        )}
        {health.google_login && health.password_login && !showPw && <button className="link" style={{ marginTop: 18 }} onClick={() => setShowPw(true)}>Use username and password instead</button>}
        {showPw && (
          <>
            {health.google_login && <div className="or">or</div>}
            <form onSubmit={submit}>
              <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username" autoComplete="username" required />
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder={creating ? "Password (10+ characters)" : "Password"}
                autoComplete={creating ? "new-password" : "current-password"} minLength={creating ? 10 : 1} required />
              <button>{health.setup_needed ? "Create admin & sign in" : signup ? "Create account" : "Sign in"}</button>
            </form>
            {health.signup_open && !health.setup_needed && (
              <button className="link" style={{ marginTop: 18 }} onClick={() => { setSignup(!signup); setError(""); }}>
                {signup ? "I already have an account" : "New here? Create an account"}</button>)}
          </>
        )}
        {error && <div className="alert">{error}</div>}
      </div>
    </div>
  );
}
