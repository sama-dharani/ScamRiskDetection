/* ScamShield client-side interactions */

document.addEventListener("DOMContentLoaded", () => {
  // Show/hide password fields
  document.querySelectorAll("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const targetId = button.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;

      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      button.textContent = isHidden ? "Hide" : "Show";
      button.setAttribute("aria-pressed", String(isHidden));
    });
  });

  // Mobile sidebar drawer toggle
  const sidebarToggle = document.querySelector("[data-sidebar-toggle]");
  const sidebar = document.getElementById("workspace-sidebar");
  if (sidebarToggle && sidebar) {
    sidebarToggle.addEventListener("click", () => {
      const opened = sidebar.classList.toggle("is-open");
      sidebarToggle.setAttribute("aria-expanded", String(opened));
    });
  }

  // Scanner sample preset buttons & character counter
  const scannerText = document.getElementById("message_text");
  const scannerChannel = document.getElementById("message_type");
  const charCounter = document.querySelector("[data-char-count]");

  const updateCharCount = () => {
    if (scannerText && charCounter) {
      charCounter.textContent = `${scannerText.value.length} / 5000 characters`;
    }
  };

  if (scannerText) {
    updateCharCount();
    scannerText.addEventListener("input", updateCharCount);
  }

  document.querySelectorAll("[data-sample-message]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!scannerText) return;
      scannerText.value = btn.getAttribute("data-sample-message") || "";
      const channel = btn.getAttribute("data-sample-channel");
      if (scannerChannel && channel) {
        scannerChannel.value = channel;
      }
      updateCharCount();
      scannerText.focus();
    });
  });
});
