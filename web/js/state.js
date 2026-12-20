/** Session state, kept in localStorage so a reload does not sign you out. */

import { api, setToken } from './api.js';

const KEY = 'prompt-guard.session';

export const state = {
  token: null,
  user: null,          // { username, role }
  visibility: null,    // VisibilitySettings
};

export const isAdmin = () => state.user?.role === 'admin';

function persist() {
  try {
    if (state.token) {
      localStorage.setItem(KEY, JSON.stringify({ token: state.token }));
    } else {
      localStorage.removeItem(KEY);
    }
  } catch {
    /* private browsing: the session simply lasts until the tab closes */
  }
}

function adopt(session) {
  state.token = session.token;
  state.user = session.user;
  state.visibility = session.visibility;
  setToken(session.token);
  persist();
  return session;
}

export async function signIn(username, password) {
  return adopt(await api.login(username, password));
}

/** Restore a stored token on boot; resolves to false when it is no longer valid. */
export async function restore() {
  let stored = null;
  try {
    stored = JSON.parse(localStorage.getItem(KEY) || 'null');
  } catch {
    stored = null;
  }
  if (!stored?.token) return false;

  setToken(stored.token);
  try {
    adopt(await api.me());
    return true;
  } catch {
    clear();
    return false;
  }
}

export async function signOut() {
  try {
    await api.logout();
  } catch {
    /* the token may already have expired; clearing locally is enough */
  }
  clear();
}

export function clear() {
  state.token = null;
  state.user = null;
  state.visibility = null;
  setToken(null);
  persist();
}

/** Refresh the cached visibility settings after an admin edits them. */
export function setVisibility(settings) {
  state.visibility = settings;
}
