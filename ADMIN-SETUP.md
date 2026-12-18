# ECE Admin Panel Setup

## Admin panel
Open `https://YOUR-DOMAIN/admin.html` after deploying. The panel supports:
- Admin sign-in with server-side credentials
- Edit the public notice, home banner text/image, course list, gallery, notes list/IDs/URLs, contact numbers, WhatsApp link and footer
- View and delete student accounts
- Export and import website-content JSON backups

## Required environment variables
Set these in Render (Environment) or your hosting provider. Do not commit `.env` or real credentials.

- `MONGODB_URI` — MongoDB Atlas connection string
- `ADMIN_EMAIL` — chosen administrator email
- `ADMIN_PASSWORD` — strong, unique admin password
- `ADMIN_TOKEN_SECRET` — random secret of at least 32 characters
- `PORT` — hosting provider usually sets this automatically

For local use, copy `.env.example` to `.env`, fill the values, then run `npm install` and `npm start`.

## Important security action
The original uploaded `server.js` contained a MongoDB username/password and a hard-coded admin password. Those credentials have been removed from the code and must be rotated in MongoDB Atlas / hosting settings immediately. The old admin password is no longer accepted. The new server hashes new student passwords and migrates old plain-text student passwords to hashes on successful login. Passwords are never shown in the admin panel.

## Notes
The content manager changes note titles, access IDs and note page URLs. Editing the actual lesson text inside note HTML files still requires editing those note files and redeploying. Gallery images can be managed by entering an existing public image path (for example `images/posterece.jpeg`) or a hosted image URL.
