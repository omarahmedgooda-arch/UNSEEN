// The areas we check. The landing page explains them and the results page answers them, with the same names and questions.
export const AREAS = [
  { id: "attack_surface", name: "Attack surface", ask: "Which of your doors are open?", about: "Sub-sites you forgot about, services that answer anyone, and the records that point to them.", from: "Certificate logs, DNS, Shodan" },
  { id: "email", name: "Email", ask: "Can someone pretend to be you?", about: "Whether your domain stops fake emails, and how many known breaches an address is in.", from: "SPF, DMARC, XposedOrNot, Hudson Rock" },
  { id: "vulns", name: "Vulnerabilities", ask: "Is anything running with a known hole?", about: "Known weaknesses in the software we can see. The ones hackers already use come first.", from: "Shodan CVEDB, CISA KEV" },
  { id: "documents", name: "Documents", ask: "What did you publish by mistake?", about: "Old files that public archives still keep, and the names and paths hidden inside documents.", from: "Wayback Machine, exiftool" },
  { id: "darkweb", name: "Dark web", ask: "Is anyone claiming to have hacked you?", about: "Ransomware claims and onion mentions, from public indexes. We never open or download leaked files.", from: "ransomware.live, Ahmia" },
  { id: "lab", name: "Active checks", ask: "What happens when we knock?", about: "Only after you prove the domain is yours: open ports, security headers, and what your firewall stops.", from: "Nmap, header and firewall tests" },
];

// One colour per result: red = fix now, orange = fix soon, yellow = improve, green = fine, grey = not checked.
export const STATE_COLOR = { Critical: "#eb5757", High: "#f2994a", Medium: "#d6b443", Low: "#4cb782", ok: "#4cb782", gap: "#5a5377" };
