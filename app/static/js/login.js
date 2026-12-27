/* Login page behaviour. */
(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", function () {
    // A contour plot of two overlapping peaks, drawn locally at any resolution.
    const terrain = document.querySelector(".terrain");
    function peak(x, y) {
      return Math.exp(-(x * x + y * y));
    }
    for (let row = 0; row < 82; row++) {
      const curve = document.createElementNS(terrain.namespaceURI, "path");
      let line = "";
      for (let x = -30; x <= 830; x += 4) {
        const u = x + row * 1.8;
        const height = 188 * peak((u - 290) / 115, (row - 36) / 25)
          + 238 * peak((u - 645) / 140, (row - 46) / 29)
          + 24 * Math.sin(u / 95 + row / 15);
        line += (line ? "L" : "M") + x + " " + (135 + row * 3.5 - height).toFixed(1);
      }
      curve.setAttribute("d", line + "V480H-30Z");
      curve.setAttribute("stroke", row === 44 ? "var(--accent)" : "currentColor");
      curve.setAttribute("stroke-width", row === 44 ? "4" : "1");
      terrain.append(curve);
    }

    const form = document.getElementById("login-form");
    const email = document.getElementById("email");
    const password = document.getElementById("password");
    const error = document.getElementById("login-error");
    const button = document.getElementById("login-btn");
    const reveal = document.getElementById("reveal-btn");

    document.querySelectorAll(".demo-account").forEach(function (account) {
      account.addEventListener("click", function () {
        document.querySelectorAll(".demo-account").forEach(item => {
          item.setAttribute("aria-pressed", item === account);
        });
        email.value = account.dataset.email;
        password.value = account.dataset.password;
        error.hidden = true;
        password.focus();
      });
    });

    reveal.addEventListener("click", function () {
      const showing = password.type === "text";
      password.type = showing ? "password" : "text";
      reveal.setAttribute("aria-label", showing ? "Show password" : "Hide password");
      reveal.textContent = showing ? "Show" : "Hide";
    });

    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      error.hidden = true;
      if (!email.value.trim() || !password.value) {
        error.textContent = "Enter your work email and password.";
        error.hidden = false;
        return;
      }
      window.ZT.setLoading(button, true, "Verifying…");
      try {
        const data = await window.ZT.api("/api/auth/login", {
          method: "POST",
          body: { email: email.value.trim(), password: password.value },
        });
        window.location.href = data.redirect || "/";
      } catch (err) {
        error.textContent = err.message;
        error.hidden = false;
        window.ZT.setLoading(button, false);
        password.select();
      }
    });
  });
})();
