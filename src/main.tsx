import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

// OAuth landing (?token=…&gh_token=…): adopt the session BEFORE first render,
// so dashboard effects never fire an unauthenticated request that 401-wipes it.
// App's mount effect sees the sessionStorage flag and loads the user profile.
try {
  const params = new URLSearchParams(window.location.search)
  const tk = params.get('token')
  if (tk) {
    localStorage.setItem('dh_token', tk)
    sessionStorage.setItem('dh_oauth_landing', '1')
    const gh = params.get('gh_token')
    if (gh) localStorage.setItem('dh_gh_token', gh)
    window.history.replaceState({}, '', window.location.pathname)
  }
} catch { /* private mode: App effect falls back to URL parsing */ }

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
