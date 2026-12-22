
document.addEventListener("DOMContentLoaded", function () {

    // Password visibility toggles
    document.querySelectorAll(".password-toggle").forEach(function (button) {
        button.addEventListener("click", function () {
            const passwordField = button.closest(".password-field");
            const input = passwordField?.querySelector("input");

            if (!input) {
                return;
            }

            const isPassword = input.type === "password";

            input.type = isPassword ? "text" : "password";
            button.textContent = isPassword ? "Hide" : "Show";

            button.setAttribute(
                "aria-label",
                isPassword ? "Hide password" : "Show password"
            );

            button.setAttribute("aria-pressed", String(isPassword));
        });
    });

    // Automatically submit page-size forms
    document.querySelectorAll(".auto-submit-on-change").forEach(function (select) {
        select.addEventListener("change", function () {
            select.form?.requestSubmit();
        });
    });

    // Confirmation prompts for forms
    document.querySelectorAll("form[data-confirm]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const message = form.dataset.confirm;

            if (message && !window.confirm(message)) {
                event.preventDefault();
            }
        });
    });

});
