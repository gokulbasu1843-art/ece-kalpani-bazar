# ECE Admin Panel Setup

## Admin panel
Open `https://YOUR-DOMAIN/admin.html` after deploying. The panel supports:
- Admin sign-in with server-side credentials
- Edit the public notice, home banner text/image, course list, gallery, notes list/IDs/URLs, contact numbers, WhatsApp link and footer
- View and delete website login accounts
- Create, edit, and delete institute admission records
- Record fee collections with payment method, receipt/transaction ID, date and status
- Record daily attendance (Present, Absent, Late, Leave); re-saving the same student/date updates the record
- View/export online-method payment ledger reports (UPI, bank transfer, card and online entries)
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

## Institute management modules
Admissions, fee collection and attendance are stored in separate MongoDB collections. Deleting an admission also deletes its linked fee and attendance records. Export buttons download CSV reports. The website JSON backup does not include these operational records; back up the MongoDB database separately.

## Online payment limitation
The Online Payments tab is a report of payment records entered in Fee Collection with UPI, Bank Transfer, Card or Online selected. It does not collect money or verify gateway transactions. To accept live online payments, integrate a payment provider (for example Razorpay) with server-side order creation and verified webhook/signature handling before marking a transaction Paid.
