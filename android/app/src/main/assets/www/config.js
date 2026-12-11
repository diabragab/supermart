/* B&M – backend (production): Cloudflare Worker + D1, source in /worker.
   With url filled: real sign-up / login, orders, shared catalog, stock and invoices.
   Leave url empty to run the offline demo (demo accounts admin / cashier / store, password 1234). */
window.BM_API = { url: "https://bm-api.diab-ragab.workers.dev",
  googleClientId: "240920035101-rb80k4vdtforgeo8qdj011a401r4gkkk.apps.googleusercontent.com" };
window.BM_FIREBASE = {};
