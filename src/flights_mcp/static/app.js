// Progressive enhancement only — every page works without this file.
(() => {
  "use strict";

  // Copy buttons: <button data-copy="#target">
  document.querySelectorAll("[data-copy]").forEach((button) => {
    button.hidden = false;
    button.addEventListener("click", async () => {
      const target = document.querySelector(button.dataset.copy);
      if (!target) return;
      const text = target.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(target);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        document.execCommand("copy");
      }
      const original = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => (button.textContent = original), 1600);
    });
  });

  // Password strength meter: <input data-meter="#meter" data-username="...">
  document.querySelectorAll("input[data-meter]").forEach((input) => {
    const meter = document.querySelector(input.dataset.meter);
    const label = meter && document.querySelector(meter.dataset.label || "");
    if (!meter) return;
    meter.hidden = false;
    const min = Number(input.getAttribute("minlength") || 12);
    const words = ["Too short", "Weak", "Fair", "Good", "Strong"];
    const score = (pw) => {
      if (pw.length < min) return pw.length ? 0 : -1;
      let classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
      let s = 1 + (pw.length >= min + 4 ? 1 : 0) + (classes >= 3 ? 1 : 0) + (pw.length >= 20 ? 1 : 0);
      const user = (input.dataset.username || "").toLowerCase();
      if (user && pw.toLowerCase().includes(user)) s = 1;
      if (new Set(pw).size < 6) s = Math.min(s, 1);
      return Math.min(4, s);
    };
    const update = () => {
      const s = score(input.value);
      meter.dataset.level = String(Math.max(0, s));
      if (label) label.textContent = s < 0 ? "" : words[Math.max(0, s)];
    };
    input.addEventListener("input", update);
    update();
  });

  // Confirm dangerous actions: <form data-confirm="Text"> uses a <dialog>.
  const dialog = document.getElementById("confirm-dialog");
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!dialog || form.dataset.confirmed === "1") return;
      event.preventDefault();
      dialog.querySelector("[data-confirm-text]").textContent = form.dataset.confirm;
      dialog.returnValue = "";
      dialog.showModal();
      dialog.addEventListener(
        "close",
        () => {
          if (dialog.returnValue === "yes") {
            form.dataset.confirmed = "1";
            form.requestSubmit();
          }
        },
        { once: true },
      );
    });
  });

  // TOTP inputs: digits only.
  document.querySelectorAll("input.code-input").forEach((input) => {
    input.addEventListener("input", () => {
      input.value = input.value.replace(/\D/g, "").slice(0, 6);
    });
  });
})();
