(function () {
  var root = document.documentElement;

  /* Theme */
  var stored = null;
  try { stored = localStorage.getItem("theme"); } catch (e) {}
  var theme = stored || (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  root.setAttribute("data-theme", theme);

  var themeBtn = document.getElementById("themeBtn");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("theme", next); } catch (e) {}
    });
  }

  /* Toasts: slide in, close by themselves */
  function dismiss(toast) {
    if (!toast || !toast.parentNode) return;
    toast.classList.add("hide");
    setTimeout(function () { if (toast.parentNode) toast.parentNode.removeChild(toast); }, 300);
  }
  document.querySelectorAll(".toast").forEach(function (toast) {
    var wait = toast.classList.contains("error") ? 7000 : 4000;
    var timer = setTimeout(function () { dismiss(toast); }, wait);
    toast.querySelector(".toast-close").addEventListener("click", function () {
      clearTimeout(timer);
      dismiss(toast);
    });
  });

  /* Confirm dialog: any form with data-confirm asks first */
  var dlg = document.getElementById("confirmDialog");
  if (dlg) {
    var titleEl = document.getElementById("confirmTitle");
    var textEl = document.getElementById("confirmText");
    var okBtn = document.getElementById("confirmOk");
    var cancelBtn = document.getElementById("confirmCancel");
    var pending = null;

    document.addEventListener("submit", function (e) {
      var form = e.target;
      var message = form.getAttribute("data-confirm");
      if (!message) return;
      e.preventDefault();

      if (typeof dlg.showModal !== "function") {
        if (window.confirm(message)) form.submit();
        return;
      }
      pending = form;
      titleEl.textContent = form.getAttribute("data-confirm-title") || "Are you sure?";
      textEl.textContent = message;
      okBtn.textContent = form.getAttribute("data-confirm-ok") || "Confirm";
      cancelBtn.textContent = form.getAttribute("data-confirm-cancel") || "Go back";
      okBtn.className = "btn " + (form.getAttribute("data-confirm-style") === "primary" ? "" : "btn-danger");
      dlg.returnValue = "";
      dlg.showModal();
    });

    dlg.addEventListener("close", function () {
      var form = pending;
      pending = null;
      if (dlg.returnValue === "ok" && form) form.submit();
    });
    dlg.addEventListener("click", function (e) {
      if (e.target === dlg) dlg.close("cancel");
    });
  }

  /* Appointment form: no dates or times in the past */
  var dateInput = document.querySelector("input[data-min-today]");
  var timeInput = document.getElementById("time");
  if (dateInput) {
    var now = new Date();
    var pad = function (n) { return String(n).padStart(2, "0"); };
    var today = now.getFullYear() + "-" + pad(now.getMonth() + 1) + "-" + pad(now.getDate());
    dateInput.min = today;
    var syncTime = function () {
      if (!timeInput) return;
      if (dateInput.value === today) {
        timeInput.min = pad(now.getHours()) + ":" + pad(now.getMinutes());
      } else {
        timeInput.removeAttribute("min");
      }
    };
    dateInput.addEventListener("change", syncTime);
    syncTime();
  }

  /* Doctor form: choosing "Other" shows a box to type the specialty */
  var spec = document.getElementById("specialty");
  var specOther = document.getElementById("specialty_other");
  if (spec && specOther) {
    var otherValue = spec.getAttribute("data-other");
    var syncSpec = function (focus) {
      var show = spec.value === otherValue;
      specOther.hidden = !show;
      specOther.required = show;
      if (show && focus) specOther.focus();
    };
    spec.addEventListener("change", function () { syncSpec(true); });
    syncSpec(false);
  }

  /* Mobile menu */
  var sidebar = document.getElementById("sidebar");
  var overlay = document.getElementById("overlay");
  var menuBtn = document.getElementById("menuBtn");
  if (!sidebar || !overlay || !menuBtn) return;

  function setMenu(open) {
    sidebar.classList.toggle("open", open);
    overlay.classList.toggle("show", open);
    menuBtn.classList.toggle("active", open);
    menuBtn.setAttribute("aria-expanded", open);
  }

  menuBtn.addEventListener("click", function () {
    setMenu(!sidebar.classList.contains("open"));
  });
  overlay.addEventListener("click", function () { setMenu(false); });
  sidebar.querySelectorAll("a").forEach(function (a) {
    a.addEventListener("click", function () { setMenu(false); });
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") setMenu(false);
  });
  window.addEventListener("resize", function () {
    if (window.innerWidth > 820) setMenu(false);
  });
})();