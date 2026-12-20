// ============================================================
// CyberLens SIEM - Dashboard JavaScript
// ============================================================

document.addEventListener("DOMContentLoaded", function () {

    console.log("CyberLens SIEM dashboard loaded.");

    // --------------------------------------------------------
    // Mobile menu
    // --------------------------------------------------------

    const mobileMenu =
        document.querySelector(".mobile-menu");

    const sidebar =
        document.querySelector(".sidebar");

    if (mobileMenu && sidebar) {

        mobileMenu.addEventListener("click", function () {

            if (sidebar.style.transform === "translateX(0px)") {

                sidebar.style.transform =
                    "translateX(-100%)";

            } else {

                sidebar.style.transform =
                    "translateX(0px)";
            }

        });

    }


    // --------------------------------------------------------
    // Chart period selector
    // --------------------------------------------------------

    const chartSelect =
        document.querySelector(".chart-select");

    if (chartSelect) {

        chartSelect.addEventListener("change", function () {

            console.log(
                "Selected period:",
                this.value
            );

        });

    }

});