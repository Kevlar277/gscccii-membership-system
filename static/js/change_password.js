document.addEventListener("DOMContentLoaded", function () {
    const passwordInput = document.getElementById("new-password");
    const container = document.getElementById("password-strength");
    const strengthText = document.getElementById("strength-text");

    if (!passwordInput || !container || !strengthText) {
        return;
    }

    function checkPasswordStrength() {
        const password = passwordInput.value;

        const checks = [
            password.length >= 15,
            /[A-Z]/.test(password),
            /[a-z]/.test(password),
            /[0-9]/.test(password),
            /[^A-Za-z0-9]/.test(password)
        ];

        const score = checks.filter(Boolean).length;

        container.className = "password-strength";

        if (!password) {
            strengthText.textContent = "Password strength: Not entered";
            return;
        }

        let strength = "Weak";

        if (score === 3) {
            strength = "Fair";
        } else if (score === 4) {
            strength = "Good";
        } else if (score === 5) {
            strength = "Strong";
        }

        container.classList.add(
            "strength-" + strength.toLowerCase()
        );

        if (!checks[0]) {
            strengthText.textContent =
                "Password strength: " + strength +
                " - at least 15 characters required";
        } else {
            strengthText.textContent = "Password strength: " + strength;
        }
    }

    passwordInput.addEventListener("input", checkPasswordStrength);
});