const TOKEN_KEY = 'dlp_access_token';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const resp = await fetch(path, { ...options, headers });
  if (resp.status === 401) {
    setStoredToken(null);
    throw new Error('登录状态已过期，请重新登录');
  }
  if (!resp.ok) {
    let detail = `请求失败 (${resp.status})`;
    try {
      const errJson = await resp.json();
      detail = errJson.detail || detail;
    } catch {
      // ignore
    }
    throw new Error(detail);
  }
  return resp.json() as Promise<T>;
}

export async function apiDownloadText(path: string): Promise<string> {
  const token = getStoredToken();
  const headers = new Headers();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const resp = await fetch(path, { headers });
  if (!resp.ok) {
    throw new Error(`导出失败 (${resp.status})`);
  }
  return resp.text();
}

export function connectConsoleWS(onMessage: (msg: Record<string, unknown>) => void): WebSocket {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${window.location.host}/ws/console`);
  ws.onmessage = (ev) => {
    try {
      onMessage(JSON.parse(ev.data));
    } catch {
      // ignore malformed messages
    }
  };
  return ws;
}
