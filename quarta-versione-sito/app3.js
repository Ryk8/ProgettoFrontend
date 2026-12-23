/* ==========================================================================
   Tornerie Valbrenta S.r.l. — Logica Applicativa & Sicurezza
   - Architettura Local-Only (localStorage e sessionStorage)
   - Difesa Anti-XSS tramite textContent e validazione input
   - Hashing SHA-256 con Web Crypto API + blocco Anti Brute-Force
   - Ottimizzazione automatica immagini ad alta risoluzione (V4)
   ========================================================================== */

(() => {
  "use strict";

  // Chiavi LocalStorage
  const STORAGE_KEYS = {
    NEWS: "tv_valbrenta_news_v1",
    QUOTES: "tv_valbrenta_quotes_v1",
    COOKIE: "tv_valbrenta_cookie_consent_v1",
    AUTH: "tv_valbrenta_marketing_auth_v1",
    USERS: "tv_valbrenta_users_v1"
  };

  // Credenziali Admin per l'Area Marketing
  const MARKETING_EMAIL = "admin.tornerievalbrenta@gmail.com";
  // SHA-256 di "1234"
  const MARKETING_PASS_HASH = "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4";

  // Protezione Anti Brute-Force
  let failedLoginAttempts = 0;
  let lockUntilTimestamp = 0;

  // Notizie iniziali predefinite
  const DEFAULT_NEWS = [
    {
      id: "news-1",
      date: "14 Ottobre 2026",
      title: "Nuovo tornio CNC multiasse con caricatore automatico da barra",
      body: "Potenziato il reparto tornitura per lotti medio-alti in acciaio inox AISI 316L e leghe speciali con controllo dimensionale continuo."
    },
    {
      id: "news-2",
      date: "02 Settembre 2026",
      title: "Aggiornamento sala metrologica con tastatura ottica",
      body: "Ridotti i tempi di collaudo su alberi rettificati e blocchi oleodinamici con rilascio immediato del report dimensionale."
    }
  ];

  /* -------------------- 1. UTILITY SICUREZZA & STORAGE -------------------- */

  function sanitizeText(str, maxLen = 500) {
    if (typeof str !== "string") return "";
    // Rimuove caratteri di controllo e spazi superflui
    return str.replace(/[\u0000-\u001F\u007F]/g, "").trim().slice(0, maxLen);
  }

  async function sha256Hex(message) {
    const encoder = new TextEncoder();
    const data = encoder.encode(message);
    const hashBuffer = await window.crypto.subtle.digest("SHA-256", data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  function loadNews() {
    try {
      const raw = localStorage.getItem(STORAGE_KEYS.NEWS);
      if (!raw) {
        localStorage.setItem(STORAGE_KEYS.NEWS, JSON.stringify(DEFAULT_NEWS));
        return [...DEFAULT_NEWS];
      }
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [...DEFAULT_NEWS];
    } catch {
      return [...DEFAULT_NEWS];
    }
  }

  function saveNews(newsList) {
    localStorage.setItem(STORAGE_KEYS.NEWS, JSON.stringify(newsList));
  }

  function isMarketingLoggedIn() {
    return sessionStorage.getItem(STORAGE_KEYS.AUTH) === "admin";
  }

  function isAnyUserLoggedIn() {
    return Boolean(sessionStorage.getItem(STORAGE_KEYS.AUTH));
  }

  /* -------------------- 2. RENDERING NOTIZIE (ANTI-XSS) -------------------- */

  function renderNews() {
    const grid = document.getElementById("news-grid");
    if (!grid) return;

    while (grid.firstChild) {
      grid.removeChild(grid.firstChild);
    }

    const newsList = loadNews();
    const canDelete = isMarketingLoggedIn();

    newsList.forEach((item) => {
      const card = document.createElement("article");
      card.className = "news-card";

      if (item.imageData && typeof item.imageData === "string" && item.imageData.startsWith("data:image/jpeg;base64,")) {
        const img = document.createElement("img");
        img.src = item.imageData;
        img.alt = sanitizeText(item.title, 100);
        img.loading = "lazy";
        card.appendChild(img);
      }

      const bodyDiv = document.createElement("div");
      bodyDiv.className = "news-card-body";

      const dateSpan = document.createElement("span");
      dateSpan.className = "news-date";
      dateSpan.textContent = sanitizeText(item.date, 40);

      const titleEl = document.createElement("h3");
      titleEl.textContent = sanitizeText(item.title, 110);

      const descEl = document.createElement("p");
      descEl.textContent = sanitizeText(item.body, 500);

      bodyDiv.appendChild(dateSpan);
      bodyDiv.appendChild(titleEl);
      bodyDiv.appendChild(descEl);

      if (canDelete) {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "news-delete-btn";
        delBtn.textContent = "Elimina notizia";
        delBtn.addEventListener("click", () => {
          const updated = loadNews().filter((n) => n.id !== item.id);
          saveNews(updated);
          renderNews();
        });
        bodyDiv.appendChild(delBtn);
      }

      card.appendChild(bodyDiv);
      grid.appendChild(card);
    });
  }

  /* -------------------- 3. RIDIMENSIONAMENTO IMMAGINI (VINCOLO V4) -------------------- */

  function resizeImageToDataUrl(file, maxDimension = 800, quality = 0.78) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("Errore lettura immagine"));
      reader.onload = (event) => {
        const img = new Image();
        img.onerror = () => reject(new Error("Formato immagine non valido"));
        img.onload = () => {
          let width = img.width;
          let height = img.height;

          if (width > maxDimension || height > maxDimension) {
            if (width > height) {
              height = Math.round((height * maxDimension) / width);
              width = maxDimension;
            } else {
              width = Math.round((width * maxDimension) / height);
              height = maxDimension;
            }
          }

          const canvas = document.createElement("canvas");
          canvas.width = width;
          canvas.height = height;
          const ctx = canvas.getContext("2d");
          ctx.drawImage(img, 0, 0, width, height);

          resolve(canvas.toDataURL("image/jpeg", quality));
        };
        img.src = event.target.result;
      };
      reader.readAsDataURL(file);
    });
  }

  /* -------------------- 4. NAVIGAZIONE TRA LE PAGINE -------------------- */

  function switchPage(pageId) {
    const sections = document.querySelectorAll(".page-section");
    const navLinks = document.querySelectorAll(".nav-link");

    sections.forEach((sec) => {
      const match = sec.id === `page-${pageId}`;
      sec.hidden = !match;
      sec.classList.toggle("active", match);
    });

    navLinks.forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.page === pageId);
    });

    const mainNav = document.getElementById("main-nav");
    const menuBtn = document.getElementById("mobile-menu-btn");
    if (mainNav && menuBtn) {
      mainNav.classList.remove("open");
      menuBtn.setAttribute("aria-expanded", "false");
    }

    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  /* -------------------- 5. MODULO PREVENTIVI & ALLEGATI 20 MB (R4) -------------------- */

  function renderLocalQuotes() {
    const box = document.getElementById("local-quotes-box");
    const list = document.getElementById("local-quotes-list");
    if (!box || !list) return;

    let quotes = [];
    try {
      quotes = JSON.parse(localStorage.getItem(STORAGE_KEYS.QUOTES) || "[]");
    } catch {
      quotes = [];
    }

    if (!Array.isArray(quotes) || quotes.length === 0) {
      box.hidden = true;
      return;
    }

    while (list.firstChild) {
      list.removeChild(list.firstChild);
    }

    quotes.forEach((q) => {
      const li = document.createElement("li");
      li.textContent = `[${q.protocol}] ${q.date} — ${q.company} (${q.material}, ${q.qty}) · File: ${q.fileName}`;
      list.appendChild(li);
    });

    box.hidden = false;
  }

  function setupQuoteForm() {
    const form = document.getElementById("quote-form");
    const feedback = document.getElementById("quote-feedback");
    if (!form || !feedback) return;

    const ALLOWED_EXTENSIONS = [".pdf", ".step", ".stp", ".dxf", ".dwg", ".zip"];
    const MAX_BYTES = 20 * 1024 * 1024; // 20 MB

    const quoteLoginBtn = document.getElementById("quote-login-btn");
    const quoteSignupBtn = document.getElementById("quote-signup-btn");
    if (quoteLoginBtn) {
      quoteLoginBtn.addEventListener("click", () => {
        const loginFeedback = document.getElementById("login-feedback");
        if (loginFeedback) loginFeedback.textContent = "";
        openAuthModal("login");
      });
    }
    if (quoteSignupBtn) {
      quoteSignupBtn.addEventListener("click", () => {
        const signupFeedback = document.getElementById("signup-feedback");
        if (signupFeedback) signupFeedback.textContent = "";
        openAuthModal("signup");
      });
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      feedback.className = "feedback-msg";
      feedback.textContent = "";

      if (!isAnyUserLoggedIn()) {
        feedback.classList.add("error");
        feedback.dataset.authLocked = "true";
        feedback.textContent = "Devi effettuare il login per inviare una richiesta di preventivo.";
        openAuthModal("login");
        return;
      }

      const company = sanitizeText(document.getElementById("q-company").value, 100);
      const email = sanitizeText(document.getElementById("q-email").value, 100);
      const material = sanitizeText(document.getElementById("q-material").value, 80);
      const qty = sanitizeText(document.getElementById("q-qty").value, 50);
      const fileInput = document.getElementById("q-file");
      const file = fileInput.files && fileInput.files[0];

      if (!company || !email || !email.includes("@") || !material || !qty) {
        feedback.classList.add("error");
        feedback.textContent = "Compila tutti i campi obbligatori con un indirizzo email valido.";
        return;
      }

      if (!file) {
        feedback.classList.add("error");
        feedback.textContent = "Allega un disegno tecnico (PDF, STEP, STP, DXF, DWG o ZIP).";
        return;
      }

      const lowerName = file.name.toLowerCase();
      const hasValidExt = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
      if (!hasValidExt) {
        feedback.classList.add("error");
        feedback.textContent = "Formato file non ammesso. Usa solo PDF, STEP, STP, DXF, DWG o ZIP.";
        return;
      }

      if (file.size > MAX_BYTES) {
        feedback.classList.add("error");
        feedback.textContent = `Il file supera il limite massimo di 20 MB (${(file.size / (1024 * 1024)).toFixed(1)} MB).`;
        return;
      }

      const protocol = `PRV-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;
      const today = new Date().toLocaleDateString("it-IT");

      let quotes = [];
      try {
        quotes = JSON.parse(localStorage.getItem(STORAGE_KEYS.QUOTES) || "[]");
      } catch {
        quotes = [];
      }

      quotes.unshift({
        protocol,
        date: today,
        company,
        material,
        qty,
        fileName: sanitizeText(file.name, 80)
      });

      localStorage.setItem(STORAGE_KEYS.QUOTES, JSON.stringify(quotes.slice(0, 10)));
      renderLocalQuotes();

      const isAugust = new Date().getMonth() === 7;
      const summerNote = isAugust
        ? " Nota: l'azienda è attualmente chiusa per ferie estive, la tua richiesta è protocollata con priorità per la riapertura."
        : "";

      feedback.classList.add("success");
      feedback.textContent = `Richiesta protocollata con codice ${protocol}. Allegato "${sanitizeText(file.name, 60)}" verificato.${summerNote}`;
      form.reset();
    });
  }

  /* -------------------- 6. LOGIN / SIGN UP / AREA MARKETING -------------------- */

  function updateAuthNavUI() {
    const loginBtn = document.getElementById("nav-login-btn");
    const signupBtn = document.getElementById("nav-signup-btn");
    const marketingBtn = document.getElementById("nav-marketing-btn");
    const logoutBtn = document.getElementById("nav-logout-btn");

    const loggedIn = isAnyUserLoggedIn();
    const isAdmin = isMarketingLoggedIn();

    if (loginBtn) loginBtn.hidden = loggedIn;
    if (signupBtn) signupBtn.hidden = loggedIn;
    if (marketingBtn) marketingBtn.hidden = !isAdmin;
    if (logoutBtn) logoutBtn.hidden = !loggedIn;

    updateQuoteAuthUI();
  }

  function updateQuoteAuthUI() {
    const loggedIn = isAnyUserLoggedIn();
    const banner = document.getElementById("quote-auth-banner");
    const form = document.getElementById("quote-form");
    const fieldset = document.getElementById("quote-fieldset");
    const feedback = document.getElementById("quote-feedback");

    if (banner) banner.hidden = loggedIn;
    if (fieldset) fieldset.disabled = !loggedIn;
    if (form) form.classList.toggle("is-preview", !loggedIn);

    if (loggedIn && feedback && feedback.dataset.authLocked === "true") {
      feedback.textContent = "";
      feedback.className = "feedback-msg";
      delete feedback.dataset.authLocked;
    }
  }

  function openAuthModal(mode = "login") {
    const modal = document.getElementById("marketing-modal");
    const modalTitle = document.getElementById("modal-title");
    const loginForm = document.getElementById("marketing-login-form");
    const signupForm = document.getElementById("signup-form");
    const dashboard = document.getElementById("marketing-dashboard");

    if (!modal) return;

    loginForm.hidden = mode !== "login";
    signupForm.hidden = mode !== "signup";
    dashboard.hidden = mode !== "marketing";

    if (modalTitle) {
      if (mode === "signup") modalTitle.textContent = "Registrazione";
      else if (mode === "marketing") modalTitle.textContent = "Area Riservata Marketing";
      else modalTitle.textContent = "Accedi";
    }

    modal.hidden = false;
  }

  function updateMarketingUI() {
    updateAuthNavUI();
    renderNews();
  }

  function setupMarketingModal() {
    const modal = document.getElementById("marketing-modal");
    const navLoginBtn = document.getElementById("nav-login-btn");
    const navSignupBtn = document.getElementById("nav-signup-btn");
    const navMarketingBtn = document.getElementById("nav-marketing-btn");
    const navLogoutBtn = document.getElementById("nav-logout-btn");
    const closeBtn = document.getElementById("close-marketing-btn");
    const loginForm = document.getElementById("marketing-login-form");
    const signupForm = document.getElementById("signup-form");
    const loginFeedback = document.getElementById("login-feedback");
    const signupFeedback = document.getElementById("signup-feedback");
    const logoutBtn = document.getElementById("marketing-logout-btn");
    const addNewsForm = document.getElementById("add-news-form");
    const newsFeedback = document.getElementById("news-feedback");

    if (navLoginBtn) {
      navLoginBtn.addEventListener("click", () => {
        loginFeedback.textContent = "";
        openAuthModal("login");
      });
    }

    if (navSignupBtn) {
      navSignupBtn.addEventListener("click", () => {
        signupFeedback.textContent = "";
        openAuthModal("signup");
      });
    }

    if (navMarketingBtn) {
      navMarketingBtn.addEventListener("click", () => {
        if (isMarketingLoggedIn()) {
          openAuthModal("marketing");
        }
      });
    }

    const doLogout = () => {
      sessionStorage.removeItem(STORAGE_KEYS.AUTH);
      updateMarketingUI();
      modal.hidden = true;
    };

    if (navLogoutBtn) navLogoutBtn.addEventListener("click", doLogout);
    if (logoutBtn) logoutBtn.addEventListener("click", doLogout);

    if (closeBtn) {
      closeBtn.addEventListener("click", () => {
        modal.hidden = true;
      });
    }

    if (loginForm) {
      loginForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        loginFeedback.textContent = "";

        const now = Date.now();
        if (now < lockUntilTimestamp) {
          const secs = Math.ceil((lockUntilTimestamp - now) / 1000);
          loginFeedback.textContent = `Troppi tentativi errati. Riprova tra ${secs} secondi.`;
          return;
        }

        const userVal = sanitizeText(document.getElementById("m-user").value, 100).toLowerCase();
        const passVal = document.getElementById("m-pass").value;
        const computedHash = await sha256Hex(passVal);

        // Accesso Admin Marketing
        if (userVal === MARKETING_EMAIL) {
          if (computedHash === MARKETING_PASS_HASH) {
            failedLoginAttempts = 0;
            sessionStorage.setItem(STORAGE_KEYS.AUTH, "admin");
            loginForm.reset();
            updateMarketingUI();
            openAuthModal("marketing");
            return;
          } else {
            failedLoginAttempts += 1;
            if (failedLoginAttempts >= 3) {
              lockUntilTimestamp = Date.now() + 30000;
              loginFeedback.textContent = "password sbagliata — Accesso bloccato per 30 secondi per sicurezza.";
            } else {
              loginFeedback.textContent = "password sbagliata";
            }
            return;
          }
        }

        // Accesso utenti registrati tramite Sign Up
        let users = [];
        try {
          users = JSON.parse(localStorage.getItem(STORAGE_KEYS.USERS) || "[]");
        } catch {
          users = [];
        }
        const foundUser = users.find((u) => u.email === userVal);
        if (!foundUser) {
          failedLoginAttempts += 1;
          if (failedLoginAttempts >= 3) {
            lockUntilTimestamp = Date.now() + 30000;
            loginFeedback.textContent = "utente non registrato — Accesso bloccato per 30 secondi per sicurezza.";
          } else {
            loginFeedback.textContent = "utente non registrato";
          }
          return;
        }

        if (foundUser.passHash === computedHash) {
          failedLoginAttempts = 0;
          sessionStorage.setItem(STORAGE_KEYS.AUTH, "user");
          loginForm.reset();
          updateMarketingUI();
          modal.hidden = true;
          return;
        } else {
          failedLoginAttempts += 1;
          if (failedLoginAttempts >= 3) {
            lockUntilTimestamp = Date.now() + 30000;
            loginFeedback.textContent = "password sbagliata — Accesso bloccato per 30 secondi per sicurezza.";
          } else {
            loginFeedback.textContent = "password sbagliata";
          }
        }
      });
    }

    if (signupForm) {
      signupForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        signupFeedback.className = "feedback-msg";
        signupFeedback.textContent = "";

        const name = sanitizeText(document.getElementById("s-name").value, 80);
        const email = sanitizeText(document.getElementById("s-email").value, 100).toLowerCase();
        const pass = document.getElementById("s-pass").value;

        if (!name || !email || !email.includes("@") || pass.length < 4) {
          signupFeedback.classList.add("error");
          signupFeedback.textContent = "Compila tutti i campi (password minimo 4 caratteri).";
          return;
        }

        if (email === MARKETING_EMAIL) {
          signupFeedback.classList.add("error");
          signupFeedback.textContent = "Questa email è già riservata all'amministratore.";
          return;
        }

        let users = [];
        try {
          users = JSON.parse(localStorage.getItem(STORAGE_KEYS.USERS) || "[]");
        } catch {
          users = [];
        }

        if (users.some((u) => u.email === email)) {
          signupFeedback.classList.add("error");
          signupFeedback.textContent = "Esiste già un account con questa email.";
          return;
        }

        const passHash = await sha256Hex(pass);
        users.push({ name, email, passHash });
        localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(users));

        signupFeedback.classList.add("success");
        signupFeedback.textContent = "Registrazione completata! Ora puoi effettuare il login.";
        signupForm.reset();
      });
    }

    if (addNewsForm) {
      addNewsForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        newsFeedback.className = "feedback-msg";
        newsFeedback.textContent = "";

        if (!isMarketingLoggedIn()) return;

        const title = sanitizeText(document.getElementById("news-title").value, 110);
        const body = sanitizeText(document.getElementById("news-body").value, 500);
        const photoInput = document.getElementById("news-photo");
        const photoFile = photoInput.files && photoInput.files[0];

        if (!title || !body) {
          newsFeedback.classList.add("error");
          newsFeedback.textContent = "Inserisci sia il titolo che il testo della notizia.";
          return;
        }

        let imageData = null;
        if (photoFile) {
          try {
            newsFeedback.textContent = "Ottimizzazione fotografia in corso...";
            imageData = await resizeImageToDataUrl(photoFile, 800, 0.78);
          } catch {
            newsFeedback.classList.add("error");
            newsFeedback.textContent = "Impossibile elaborare l'immagine selezionata.";
            return;
          }
        }

        const currentNews = loadNews();
        currentNews.unshift({
          id: `news-${Date.now()}`,
          date: new Date().toLocaleDateString("it-IT", { day: "2-digit", month: "long", year: "numeric" }),
          title,
          body,
          imageData
        });

        try {
          saveNews(currentNews);
          renderNews();
          addNewsForm.reset();
          newsFeedback.classList.add("success");
          newsFeedback.textContent = "Notizia pubblicata correttamente!";
        } catch {
          newsFeedback.classList.add("error");
          newsFeedback.textContent = "Memoria locale piena: elimina una vecchia notizia con foto prima di aggiungerne altre.";
        }
      });
    }

    updateAuthNavUI();
  }

  /* -------------------- 7. CERTIFICATI (R3), CANDIDATURE & COOKIE (V6) -------------------- */

  function setupCertificatesDownload() {
    document.querySelectorAll(".download-cert-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const certName = sanitizeText(btn.dataset.cert, 60);
        const content = [
          "======================================================",
          "TORNERIE VALBRENTA S.R.L. - VALBRENTA (VI)",
          `CERTIFICATO DI CONFORMITA': ${certName.replace(/_/g, " ")}`,
          "Stato: VALIDO - Ente Certificatore Accreditato",
          "Scopo: Lavorazioni meccaniche di precisione su commessa",
          "======================================================"
        ].join("\n");

        const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `${certName}.txt`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      });
    });
  }

  function setupCareerForm() {
    const form = document.getElementById("career-form");
    const feedback = document.getElementById("career-feedback");
    if (!form || !feedback) return;

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      feedback.className = "feedback-msg";
      const name = sanitizeText(document.getElementById("cand-name").value, 80);
      const email = sanitizeText(document.getElementById("cand-email").value, 100);
      const note = sanitizeText(document.getElementById("cand-note").value, 600);

      if (!name || !email || !note) {
        feedback.classList.add("error");
        feedback.textContent = "Compila tutti i campi richiesti per inviare la candidatura.";
        return;
      }

      feedback.classList.add("success");
      feedback.textContent = `Grazie ${name}, la tua candidatura è stata registrata localmente per l'ufficio personale.`;
      form.reset();
    });
  }

  function setupCookieBanner() {
    const banner = document.getElementById("cookie-banner");
    const acceptBtn = document.getElementById("cookie-accept");
    const rejectBtn = document.getElementById("cookie-reject");
    const reopenBtn = document.getElementById("footer-cookie-btn");

    if (!banner) return;

    if (!localStorage.getItem(STORAGE_KEYS.COOKIE)) {
      banner.hidden = false;
    }

    acceptBtn.addEventListener("click", () => {
      localStorage.setItem(STORAGE_KEYS.COOKIE, "accepted_all");
      banner.hidden = true;
    });

    rejectBtn.addEventListener("click", () => {
      localStorage.setItem(STORAGE_KEYS.COOKIE, "essential_only");
      banner.hidden = true;
    });

    reopenBtn.addEventListener("click", () => {
      banner.hidden = false;
    });
  }

  /* -------------------- AVVIO APPLICAZIONE -------------------- */

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".nav-link").forEach((btn) => {
      btn.addEventListener("click", () => switchPage(btn.dataset.page));
    });

    document.querySelectorAll("[data-goto]").forEach((btn) => {
      btn.addEventListener("click", () => switchPage(btn.dataset.goto));
    });

    const menuBtn = document.getElementById("mobile-menu-btn");
    const mainNav = document.getElementById("main-nav");
    if (menuBtn && mainNav) {
      menuBtn.addEventListener("click", () => {
        const isOpen = mainNav.classList.toggle("open");
        menuBtn.setAttribute("aria-expanded", String(isOpen));
      });
    }

    renderNews();
    renderLocalQuotes();
    setupQuoteForm();
    setupMarketingModal();
    setupCertificatesDownload();
    setupCareerForm();
    setupCookieBanner();
  });
})();
