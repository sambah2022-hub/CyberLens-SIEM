(function () {

    "use strict";

    const REFRESH_INTERVAL = 3000;

    const API_URLS = {
        dashboard: "/api/dashboard/live",
        alerts: "/api/dashboard/new-alerts"
    };

    let autoRefreshEnabled = true;
    let requestInProgress = false;
    let previousSignature = null;
    let latestAlertId = null;
    let notificationCount = 0;
    let connectionError = false;


    // ========================================================
    // DOM UTILITIES
    // ========================================================

    function getElement(id) {

        return document.getElementById(id);

    }


    function setText(id, value) {

        const element = getElement(id);

        if (element) {

            element.textContent = value;

        }

    }


    // ========================================================
    // API REQUESTS
    // ========================================================

    async function fetchData(url, responseType = "json") {

        const controller = new AbortController();

        const timeout = setTimeout(() => {

            controller.abort();

        }, 10000);

        try {

            const response = await fetch(url, {

                method: "GET",

                cache: "no-store",

                credentials: "same-origin",

                signal: controller.signal

            });

            if (!response.ok) {

                throw new Error(
                    `Request failed: ${response.status}`
                );

            }

            if (responseType === "text") {

                return await response.text();

            }

            return await response.json();

        } finally {

            clearTimeout(timeout);

        }

    }


    // ========================================================
    // CONNECTION STATUS
    // ========================================================

    function updateConnectionStatus(connected) {

        const element = getElement(
            "liveConnectionStatus"
        );

        if (!element) return;

        element.textContent = connected
            ? "Connected"
            : "Disconnected";

        element.style.color = connected
            ? "#4ade80"
            : "#f87171";

    }


    // ========================================================
    // MONITORING STATUS
    // ========================================================

    function updateMonitoringStatus(monitoring) {

        if (!monitoring) return;

        const colors = {

            RUNNING: "#4ade80",

            STOPPED: "#94a3b8",

            STOPPING: "#fbbf24",

            ERROR: "#f87171"

        };

        const status = monitoring.status || "UNKNOWN";

        const element = getElement(
            "dashboardMonitoringStatus"
        );

        if (element) {

            element.textContent = status;

            element.style.color =
                colors[status] || "#94a3b8";

        }

        const systemMonitor = getElement(
            "dashboardSystemMonitor"
        );

        if (systemMonitor) {

            if (status === "RUNNING") {

                systemMonitor.textContent =
                    `Running — ${monitoring.source || "Active source"}`;

            } else if (status === "ERROR") {

                systemMonitor.textContent =
                    "Monitoring error";

            } else if (status === "STOPPING") {

                systemMonitor.textContent =
                    "Stopping monitoring";

            } else {

                systemMonitor.textContent =
                    "Monitoring stopped";

            }

            systemMonitor.style.color =
                colors[status] || "#94a3b8";

        }

    }


    // ========================================================
    // LIVE SECURITY NOTIFICATIONS
    // ========================================================

    function showNotification(alert) {

        const container = getElement(
            "liveNotificationContainer"
        );

        if (!container) return;

        const severity = String(
            alert.severity || "INFO"
        ).toUpperCase();

        const colors = {

            CRITICAL: "#ef4444",

            HIGH: "#f97316",

            MEDIUM: "#eab308",

            LOW: "#3b82f6",

            INFO: "#94a3b8"

        };

        const color = colors[severity] || "#94a3b8";

        const notification =
            document.createElement("div");

        notification.className =
            "live-threat-notification";

        notification.style.borderLeftColor = color;


        // Notification heading

        const heading = document.createElement("strong");

        heading.textContent =
            `${severity} SECURITY ALERT`;

        heading.style.color = color;


        // Alert title

        const title = document.createElement("div");

        title.className = "mt-2";

        title.textContent =
            alert.title || "Security event detected";


        // Alert details

        const details = document.createElement("div");

        details.className =
            "live-notification-details";

        details.textContent =

            `Source IP: ${alert.source_ip || "Unknown"} | ` +

            `Risk: ${alert.risk_score ?? 0}/100`;


        // Close button

        const closeButton =
            document.createElement("button");

        closeButton.type = "button";

        closeButton.className =
            "live-notification-close";

        closeButton.textContent = "×";

        closeButton.setAttribute(
            "aria-label",
            "Close notification"
        );

        closeButton.addEventListener("click", () => {

            notification.remove();

        });


        notification.append(

            closeButton,

            heading,

            title,

            details

        );


        // Investigation link

        const alertId = Number(alert.id);

        if (

            Number.isSafeInteger(alertId) &&

            alertId > 0

        ) {

            const investigationLink =
                document.createElement("a");

            investigationLink.href =
                `/investigation/${alertId}`;

            investigationLink.className =
                "btn btn-sm btn-outline-primary mt-3";

            investigationLink.textContent =
                "Investigate Alert";

            notification.appendChild(
                investigationLink
            );

        }


        // Display notification

        container.prepend(notification);

        while (container.children.length > 5) {

            container.lastElementChild.remove();

        }

        notificationCount++;

        setText(
            "liveNotificationCount",
            notificationCount
        );


        // Automatically remove notification

        setTimeout(() => {

            notification.remove();

        }, 15000);

    }


    // ========================================================
    // FETCH NEW SECURITY ALERTS
    // ========================================================

    async function fetchNewAlerts() {

        if (latestAlertId === null) return;

        const url =

            `${API_URLS.alerts}?after_id=` +

            encodeURIComponent(latestAlertId);

        const data = await fetchData(url);

        if (

            !data.success ||

            !Array.isArray(data.alerts)

        ) {

            throw new Error(
                "Invalid security alert response."
            );

        }

        data.alerts.forEach(alert => {

            showNotification(alert);

        });

        const nextId = Number(data.latest_id);

        if (

            Number.isSafeInteger(nextId) &&

            nextId >= latestAlertId

        ) {

            latestAlertId = nextId;

        }

    }


    // ========================================================
    // UPDATE DASHBOARD SECTIONS
    // ========================================================

    function updateDashboardSections(newDocument) {

        const sectionIds = [

            "dashboardTotalEvents",

            "dashboardTotalAlerts",

            "dashboardHighRisk",

            "dashboardSourceCount",

            "dashboardRiskLegend",

            "dashboardRecentAlerts",

            "dashboardTopIPs",

            "dashboardRecentEvents"

        ];

        sectionIds.forEach(id => {

            const currentElement = getElement(id);

            const newElement =
                newDocument.getElementById(id);

            if (!currentElement || !newElement) {

                return;

            }

            if (

                currentElement.innerHTML !==

                newElement.innerHTML

            ) {

                currentElement.replaceWith(

                    document.importNode(
                        newElement,
                        true
                    )

                );

            }

        });

    }


    // ========================================================
    // LIVE CHART UPDATES
    // ========================================================

    function updateDashboardCharts(newDocument) {

        if (typeof Chart === "undefined") {

            return;

        }

        const chartDataElement =
            newDocument.getElementById(
                "liveDashboardChartData"
            );

        if (!chartDataElement) {

            return;

        }

        let chartData;

        try {

            chartData = JSON.parse(
                chartDataElement.textContent
            );

        } catch (error) {

            console.error(
                "Invalid CyberLens chart data:",
                error
            );

            return;

        }


        Object.entries(chartData).forEach(

            ([chartId, data]) => {

                const canvas = getElement(chartId);

                if (!canvas) return;

                const chart = Chart.getChart(canvas);

                if (!chart) return;


                // Update chart labels

                if (Array.isArray(data.labels)) {

                    chart.data.labels = data.labels;

                }


                // Update chart datasets

                if (Array.isArray(data.datasets)) {

                    data.datasets.forEach(

                        (dataset, index) => {

                            if (

                                chart.data.datasets[index] &&

                                Array.isArray(dataset)

                            ) {

                                chart.data.datasets[index].data =
                                    dataset;

                            }

                        }

                    );

                }


                // Refresh chart without recreating it

                chart.update("none");

            }

        );


        // Keep the local chart data synchronized

        const currentChartData = getElement(
            "liveDashboardChartData"
        );

        if (currentChartData) {

            currentChartData.textContent =
                chartDataElement.textContent;

        }

    }


    // ========================================================
    // REFRESH DASHBOARD CONTENT
    // ========================================================

    async function refreshDashboardContent() {

        const html = await fetchData(

            window.location.href,

            "text"

        );

        const parser = new DOMParser();

        const newDocument = parser.parseFromString(

            html,

            "text/html"

        );

        if (

            !newDocument.getElementById(
                "liveDashboardContent"
            )

        ) {

            throw new Error(

                "Dashboard content is unavailable."

            );

        }

        updateDashboardSections(newDocument);

        updateDashboardCharts(newDocument);

    }


    // ========================================================
    // GENERATE DASHBOARD SIGNATURE
    // ========================================================

    function generateSignature(data) {

        return JSON.stringify({

            statistics: data.statistics,

            latest_event_id: data.latest_event_id,

            latest_alert_id: data.latest_alert_id,

            current_day: new Date()
                .toISOString()
                .slice(0, 10)

        });

    }


    // ========================================================
    // MAIN LIVE DASHBOARD REFRESH
    // ========================================================

    async function refreshLiveDashboard() {

        if (

            !autoRefreshEnabled ||

            requestInProgress

        ) {

            return;

        }

        requestInProgress = true;

        try {

            const data = await fetchData(
                API_URLS.dashboard
            );

            if (!data.success) {

                throw new Error(
                    "Invalid dashboard response."
                );

            }

            updateConnectionStatus(true);

            updateMonitoringStatus(data.monitoring);


            // Initialize alert tracking

            const serverAlertId = Number(
                data.latest_alert_id || 0
            );

            if (latestAlertId === null) {

                latestAlertId = serverAlertId;

            } else if (

                serverAlertId > latestAlertId

            ) {

                await fetchNewAlerts();

            } else if (

                serverAlertId < latestAlertId

            ) {

                latestAlertId = serverAlertId;

            }


            // Detect changes in security data

            const signature = generateSignature(data);

            if (

                previousSignature === null ||

                signature !== previousSignature

            ) {

                await refreshDashboardContent();

                previousSignature = signature;

            }


            // Update refresh timestamp

            const updatedAt = new Date(
                data.updated_at
            );

            setText(

                "dashboardLastUpdated",

                Number.isNaN(updatedAt.getTime())

                    ? new Date().toLocaleTimeString()

                    : updatedAt.toLocaleTimeString()

            );

            connectionError = false;

        } catch (error) {

            updateConnectionStatus(false);

            setText(

                "dashboardMonitoringStatus",

                "Unavailable"

            );

            setText(

                "dashboardSystemMonitor",

                "Connection unavailable"

            );

            if (!connectionError) {

                console.error(

                    "CyberLens live dashboard error:",

                    error

                );

                connectionError = true;

            }

        } finally {

            requestInProgress = false;

        }

    }


    // ========================================================
    // AUTOMATIC REFRESH CONTROL
    // ========================================================

    function toggleAutoRefresh() {

        autoRefreshEnabled = !autoRefreshEnabled;

        setText(

            "liveRefreshState",

            autoRefreshEnabled ? "ON" : "OFF"

        );

        const button = getElement(
            "toggleLiveRefresh"
        );

        if (button) {

            button.className = autoRefreshEnabled

                ? "btn btn-sm btn-outline-success"

                : "btn btn-sm btn-outline-secondary";

        }

        if (autoRefreshEnabled) {

            previousSignature = null;

            refreshLiveDashboard();

        }

    }


    // ========================================================
    // APPLICATION INITIALIZATION
    // ========================================================

    function initializeLiveDashboard() {

        if (!getElement("liveDashboardContent")) {

            return;

        }

        const toggleButton = getElement(
            "toggleLiveRefresh"
        );

        if (toggleButton) {

            toggleButton.addEventListener(

                "click",

                toggleAutoRefresh

            );

        }

        refreshLiveDashboard();

        setInterval(

            refreshLiveDashboard,

            REFRESH_INTERVAL

        );


        // Refresh when returning to the browser tab

        document.addEventListener(

            "visibilitychange",

            () => {

                if (

                    !document.hidden &&

                    autoRefreshEnabled

                ) {

                    refreshLiveDashboard();

                }

            }

        );

        console.log(

            "[CyberLens] Live dashboard initialized."

        );

    }


    if (document.readyState === "loading") {

        document.addEventListener(

            "DOMContentLoaded",

            initializeLiveDashboard

        );

    } else {

        initializeLiveDashboard();

    }

})();