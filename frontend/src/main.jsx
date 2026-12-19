import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import Landing from "./pages/Landing.jsx";
import "./styles.css";

// "/" is the public landing page; everything under /app is the platform (login required).
const page = window.location.pathname.startsWith("/app") ? <App /> : <Landing />;
createRoot(document.getElementById("root")).render(page);
