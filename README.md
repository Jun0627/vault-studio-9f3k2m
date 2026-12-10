# vault

Static single-page site. Content is encrypted at rest (`assets/data.enc.json`) and
decrypted in the browser after the 4-digit unlock.

- `index.html` — shell and lock screen
- `assets/style.css` — theme
- `assets/app.js` — unlock, tabs, notes (localStorage), file shelf (IndexedDB)
