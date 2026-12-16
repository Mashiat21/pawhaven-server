# PawHaven Server

Backend for PawHaven, a pet adoption and donation platform. Built with Node.js, Express and MongoDB.

## Setup

```bash
npm install
cp .env.example .env
npm run dev
```

`.env` values:

| Variable | What it is |
|---|---|
| `DB_URI` | MongoDB connection string |
| `DB_NAME` | Database name (default `PawHavenDb`) |
| `ACCESS_TOKEN_SECRET` | Any long random string for signing JWT |
| `STRIPE_SECRET_KEY` | Stripe secret key (test mode) |
| `FIREBASE_PROJECT_ID` | Firebase project id, used to verify login tokens |
| `ADMIN_EMAIL` | This email becomes admin the first time it logs in |
| `CLIENT_URL` | Frontend URL(s) for CORS, comma separated |

## API

Login flow: the client signs in with Firebase, sends the Firebase id token to `POST /jwt`, and gets back our own JWT. All protected routes need `Authorization: Bearer <token>`.

| Method | Route | Access |
|---|---|---|
| POST | /jwt | public |
| GET / PATCH | /users/me | user |
| GET | /users | admin |
| PATCH | /users/:id/role, /users/:id/ban | admin |
| GET | /pets?page&search&category | public |
| GET | /pets/:id | public |
| GET | /my-pets | user |
| GET | /all-pets | admin |
| POST | /pets | user |
| PUT / DELETE | /pets/:id | owner or admin |
| PATCH | /pets/:id/status | owner or admin |
| POST | /requests | user |
| GET | /my-requests, /received-requests | user |
| PATCH | /requests/:id (accept / reject) | pet owner or admin |
| DELETE | /requests/:id (cancel) | requester |
| GET | /campaigns?page, /campaigns/:id | public |
| GET | /my-campaigns | user |
| GET | /all-campaigns | admin |
| POST | /campaigns | user |
| PUT | /campaigns/:id | owner or admin |
| PATCH | /campaigns/:id/pause | owner or admin |
| DELETE | /campaigns/:id | admin |
| GET | /campaigns/:id/donors | owner or admin |
| POST | /create-payment-intent | user |
| POST | /donations | user |
| GET | /my-donations | user |
| GET | /donations | admin |
| POST | /donations/:id/refund | donor or admin |
| GET | /admin/stats | admin |

## Deploy

The project has a `vercel.json`, so it can be deployed to Vercel. Add the same environment variables in the Vercel dashboard.
