/* MediCare Clinic — progressive enhancement
   Vanilla JS only. Every form still works without JavaScript. */
(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", function () {
    initNavToggle();
    initFlashDismiss();
    initPasswordReveal();
    initConfirmForms();
    initDateMinimums();
    initPaymentSimulation();
  });

  function initNavToggle() {
    var toggle = document.getElementById("navToggle");
    var links = document.getElementById("navLinks");
    if (!toggle || !links) return;
    toggle.addEventListener("click", function () {
      var open = links.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    links.addEventListener("click", function (event) {
      if (event.target.tagName === "A") {
        links.classList.remove("is-open");
        toggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  function initFlashDismiss() {
    var stack = document.getElementById("flashStack");
    if (!stack) return;
    stack.querySelectorAll(".alert-close").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var alert = btn.closest(".alert");
        if (alert) fadeOut(alert);
      });
    });
    // Auto-dismiss after 6 seconds.
    window.setTimeout(function () {
      stack.querySelectorAll(".alert").forEach(fadeOut);
    }, 6000);
  }

  function fadeOut(el) {
    el.style.transition = "opacity .3s ease, transform .3s ease";
    el.style.opacity = "0";
    el.style.transform = "translateX(20px)";
    window.setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 320);
  }

  function initPasswordReveal() {
    document.querySelectorAll("[data-reveal]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var input = document.querySelector(btn.getAttribute("data-reveal"));
        if (!input) return;
        var showing = input.type === "text";
        input.type = showing ? "password" : "text";
        btn.textContent = showing ? "Show" : "Hide";
      });
    });
  }

  function initConfirmForms() {
    document.querySelectorAll("form[data-confirm]").forEach(function (form) {
      form.addEventListener("submit", function (event) {
        if (form.dataset.confirmed === "1") return;
        var message = form.getAttribute("data-confirm") || "Are you sure?";
        if (window.confirm(message)) {
          form.dataset.confirmed = "1";
        } else {
          event.preventDefault();
        }
      });
    });
  }

  function initDateMinimums() {
    var today = new Date();
    var min = today.getFullYear() + "-" +
      String(today.getMonth() + 1).padStart(2, "0") + "-" +
      String(today.getDate()).padStart(2, "0");
    document.querySelectorAll('input[type="date"]').forEach(function (input) {
      if (!input.min) input.min = min;
    });
  }

  function initPaymentSimulation() {
    document.querySelectorAll("form[data-simulate]").forEach(function (form) {
      form.addEventListener("submit", function () {
        var overlay = document.createElement("div");
        overlay.className = "sim-overlay is-on";
        overlay.innerHTML =
          '<div class="sim-box"><div class="spinner"></div>' +
          "<p><strong>" + (form.getAttribute("data-simulate") || "Processing…") +
          "</strong></p><p class=\"hint\">No real payment is being made.</p></div>";
        document.body.appendChild(overlay);
      });
    });
  }
})();
