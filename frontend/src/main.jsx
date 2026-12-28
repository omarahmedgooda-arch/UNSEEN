import { createRoot } from "react-dom/client";
import App from "./App.jsx";
import "./styles.css";

// One site: "/" is the home page for everyone. After sign-in the same page also shows your scans.
createRoot(document.getElementById("root")).render(<App />);
