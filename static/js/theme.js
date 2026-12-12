// Light/dark theme: follows the system setting until the person picks one.
// Loaded in <head> (before the page paints) so there is no flash of the wrong theme.
(function () {
    var root = document.documentElement;
    var KEY = "phishguard-theme";

    function systemTheme() {
        return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
            ? "dark"
            : "light";
    }

    var saved = null;

    try {
        saved = window.localStorage.getItem(KEY);
    } catch (error) {
        // Storage can be blocked; the system theme is used then.
    }

    root.setAttribute("data-theme", saved === "dark" || saved === "light" ? saved : systemTheme());

    document.addEventListener("DOMContentLoaded", function () {
        var button = document.getElementById("theme-toggle");

        if (!button) {
            return;
        }

        button.addEventListener("click", function () {
            var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";

            root.setAttribute("data-theme", next);

            try {
                window.localStorage.setItem(KEY, next);
            } catch (error) {
                // Ignore: the choice just will not be remembered.
            }
        });
    });
})();
