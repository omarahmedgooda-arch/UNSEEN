import { useEffect, useState } from "react";
import { api } from "./api.js";
import Home from "./pages/Home.jsx";
import ScanView from "./pages/ScanView.jsx";
import Scope from "./pages/Scope.jsx";
import Requests from "./pages/Requests.jsx";
import Settings from "./pages/Settings.jsx";

// Tiny router: / and /app (home), /app/scan/<id>, /app/requests, /app/scope, /app/settings (browser back/forward work).
function parse() {
  const p = window.location.pathname.replace(/\/+$/, "");
  const m = p.match(/^\/app\/scan\/(\d+)$/);
  if (m) return { page: "scan", id: Number(m[1]) };
  if (p === "/app/requests") return { page: "requests" };
  if (p === "/app/scope") return { page: "scope" };
  if (p === "/app/settings") return { page: "settings" };
  return { page: "home" };
}

export default function App() {
  const [user, setUser] = useState(undefined);        // undefined = loading, null = logged out
  const [route, setRoute] = useState(parse());
  const [waiting, setWaiting] = useState(0);          // requests waiting for the admin
  const count = (list) => setWaiting(list.filter((r) => r.status === "pending").length);

  useEffect(() => {
    api("/api/auth/me").then(setUser).catch(() => setUser(null));
    const back = () => setRoute(parse());
    window.addEventListener("popstate", back);
    return () => window.removeEventListener("popstate", back);
  }, []);

  // The admin sees new requests without a refresh.
  useEffect(() => {
    if (user?.role !== "admin") return;
    const load = () => api("/api/requests").then(count).catch(() => {});
    load();
    const t = setInterval(load, 20000);
    return () => clearInterval(t);
  }, [user]);

  const go = (path) => { window.history.pushState({}, "", path); setRoute(parse()); window.scrollTo(0, 0); };
  const logout = async () => { await api("/api/auth/logout", { method: "POST" }); setUser(null); go("/"); };

  if (user === undefined) return null;

  const link = (path, label, on) => (
    <a href={path} className={on ? "on" : ""} onClick={(e) => { e.preventDefault(); go(path); }}>{label}</a>);
  const home = route.page === "home";

  // Visitor: the home page. Any other address opens it with the sign-in card in the eye.
  if (user === null) return (
    <>
      <header className="top visitor">
        {link("/", <span className="wm">UNSEEN</span>, false)}
        <nav className="links"><a href="#checks">What we check</a><a href="#how">How it works</a><a href="#modes">Passive and active</a></nav>
        <div className="me"><button className="small" onClick={() => go("/app")}>Sign in</button></div>
      </header>
      <Home user={null} signIn={window.location.pathname.startsWith("/app")} onLogin={setUser} go={go} />
    </>
  );

  return (
    <>
      <header className="top">
        {link("/", <span className="wm">UNSEEN</span>, false)}
        <nav className="links">
          {link("/", "Scans", home || route.page === "scan")}
          {link("/app/requests", <>Requests{user.role === "admin" && waiting > 0 && <b className="count">{waiting}</b>}</>, route.page === "requests")}
          {link("/app/scope", "Scope", route.page === "scope")}
          {link("/app/settings", "Settings", route.page === "settings")}
        </nav>
        <div className="me"><span>{user.email || user.username}</span><button className="link" onClick={logout}>Log out</button></div>
      </header>
      {home && <Home user={user} open={(id) => go(`/app/scan/${id}`)} go={go} />}
      {route.page === "scan" && <ScanView id={route.id} back={() => go("/")} open={(id) => go(`/app/scan/${id}`)} go={go} />}
      {route.page === "requests" && <Requests user={user} go={go} onChange={count} />}
      {route.page === "scope" && <Scope user={user} />}
      {route.page === "settings" && <Settings user={user} />}
    </>
  );
}
