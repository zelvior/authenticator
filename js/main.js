/** Aegis Authenticator — entry point. */
import { initApp } from './ui.js';

initApp().catch((err) => {
  console.error('Failed to start Aegis Authenticator:', err);
  document.body.innerHTML =
    '<div style="font-family:sans-serif;padding:40px;text-align:center">' +
    '<div style="font-size:40px;color:#e05252;margin-bottom:12px">' +
    '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 4l9 16H3L12 4z"/><path d="M12 10v4M12 17h0"/></svg></div>' +
    '<h2>Could not start</h2><p>This app requires a secure context (HTTPS or localhost). ' +
    'If you opened it directly from disk, serve it with a local web server instead.</p></div>';
});
