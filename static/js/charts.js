// ============================================================
// CyberLens SIEM - Database-Driven Dashboard Charts
// ============================================================

document.addEventListener("DOMContentLoaded", function () {

    const dashboardData = window.cyberLensDashboardData;

    function showChartMessage(canvas, message) {

        if (!canvas) return;

        const notice = document.createElement("div");

        notice.className = "text-secondary text-center p-4";
        notice.textContent = message;

        canvas.replaceWith(notice);
    }


    const threatCanvas =
        document.getElementById("threatActivityChart");

    const riskCanvas =
        document.getElementById("riskDistributionChart");


    // Check Chart.js availability

    if (typeof Chart === "undefined") {

        console.error("CyberLens: Chart.js failed to load.");

        showChartMessage(
            threatCanvas,
            "Chart library unavailable."
        );

        showChartMessage(
            riskCanvas,
            "Chart library unavailable."
        );

        return;
    }


    // Check backend data

    if (!dashboardData) {

        console.error("CyberLens: Dashboard data is missing.");

        showChartMessage(threatCanvas, "Dashboard data unavailable.");
        showChartMessage(riskCanvas, "Dashboard data unavailable.");

        return;
    }


    // --------------------------------------------------------
    // Security Event Activity
    // --------------------------------------------------------

    if (threatCanvas) {

        new Chart(threatCanvas, {

            type: "line",

            data: {

                labels: dashboardData.activityLabels,

                datasets: [{

                    label: "Security Events",

                    data: dashboardData.activityValues,

                    borderColor: "#3b82f6",

                    backgroundColor:
                        "rgba(59, 130, 246, 0.12)",

                    borderWidth: 2,

                    fill: true,

                    tension: 0.4,

                    pointRadius: 4,

                    pointHoverRadius: 6

                }]

            },

            options: {

                responsive: true,

                maintainAspectRatio: false,

                interaction: {
                    intersect: false,
                    mode: "index"
                },

                plugins: {

                    legend: {

                        labels: {
                            color: "#94a3b8"
                        }

                    }

                },

                scales: {

                    x: {

                        grid: {
                            color: "rgba(148,163,184,0.08)"
                        },

                        ticks: {
                            color: "#94a3b8"
                        }

                    },

                    y: {

                        beginAtZero: true,

                        grid: {
                            color: "rgba(148,163,184,0.08)"
                        },

                        ticks: {
                            color: "#94a3b8",
                            precision: 0
                        }

                    }

                }

            }

        });

    }


    // --------------------------------------------------------
    // Risk Distribution
    // --------------------------------------------------------

    if (riskCanvas) {

        const riskColors = {

            Info: "#64748b",

            Low: "#22c55e",

            Medium: "#eab308",

            High: "#f97316",

            Critical: "#ef4444"

        };


        const totalRiskEvents = dashboardData.riskValues.reduce(
            (total, value) => total + value,
            0
        );


        if (totalRiskEvents === 0) {

            showChartMessage(
                riskCanvas,
                "No security events available."
            );

            return;
        }


        new Chart(riskCanvas, {

            type: "doughnut",

            data: {

                labels: dashboardData.riskLabels,

                datasets: [{

                    data: dashboardData.riskValues,

                    backgroundColor:
                        dashboardData.riskLabels.map(
                            label => riskColors[label] || "#64748b"
                        ),

                    borderColor: "#101824",

                    borderWidth: 3,

                    hoverOffset: 5

                }]

            },

            options: {

                responsive: true,

                maintainAspectRatio: false,

                cutout: "72%",

                plugins: {

                    legend: {
                        display: false
                    },

                    tooltip: {

                        callbacks: {

                            label: function (context) {

                                const count = context.raw;

                                const percentage =
                                    (count / totalRiskEvents * 100)
                                    .toFixed(1);

                                return `${context.label}: ${count} events (${percentage}%)`;

                            }

                        }

                    }

                }

            }

        });

    }

});