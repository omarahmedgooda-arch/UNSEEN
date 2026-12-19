// Every backend call goes through here. The session is an HttpOnly cookie (JavaScript cannot read it);
// the custom header is our CSRF protection.
export async function api(path, options = {}) {
  const isForm = options.body instanceof FormData;
  const res = await fetch(path, {
    method: options.method || "GET",
    credentials: "same-origin",
    headers: { "X-Requested-With": "unseen", ...(isForm ? {} : { "Content-Type": "application/json" }) },
    body: options.body ? (isForm ? options.body : JSON.stringify(options.body)) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const d = data.detail;
    const err = new Error(typeof d === "string" ? d : d?.reason || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}
