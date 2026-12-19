
let currentData = null;
let livePolling = null;

const $ = (id) => document.getElementById(id);

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function toast(message) {
    const element = $("toast");
    if (!element) return;

    element.textContent = message;
    element.classList.add("show");

    setTimeout(() => element.classList.remove("show"), 3000);
}

async function api(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error || data.message || "Request failed");
    }

    return data;
}

/* ---------------- PAGE NAVIGATION ---------------- */

document.querySelectorAll(".nav-item").forEach(item => {
    item.addEventListener("click", () => {
        document.querySelectorAll(".nav-item").forEach(nav =>
            nav.classList.remove("active")
        );

        item.classList.add("active");

        document.querySelectorAll(".page").forEach(page =>
            page.classList.remove("active-page")
        );

        const target = item.dataset.page;
        const page = $(target);

        if (page) page.classList.add("active-page");
    });
});

/* ---------------- DASHBOARD METRICS ---------------- */

function renderMetrics(data) {
    const metrics = {
        "total-packets": data.total_packets,
        "ip-packets": data.ip_packets,
        "traffic-volume": formatBytes(data.total_bytes),
        "threat-findings": data.alerts?.length || 0
    };

    Object.entries(metrics).forEach(([id, value]) => {
        if ($(id)) $(id).textContent = value ?? 0;
    });
}

/* ---------------- PROTOCOL CHART ---------------- */

function renderProtocols(protocols) {
    const canvas = $("protocol-chart");
    if (!canvas || typeof Chart === "undefined") return;

    if (window.protocolChart) window.protocolChart.destroy();

    window.protocolChart = new Chart(canvas, {
        type: "doughnut",
        data: {
            labels: Object.keys(protocols || {}),
            datasets: [{
                data: Object.values(protocols || {})
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false
        }
    });
}

/* ---------------- DESTINATION CHART ---------------- */

function renderDestinations(destinations) {
    const canvas = $("destination-chart");
    if (!canvas || typeof Chart === "undefined") return;

    if (window.destinationChart) window.destinationChart.destroy();

    const entries = Object.entries(destinations || {}).slice(0, 8);

    window.destinationChart = new Chart(canvas, {
        type: "bar",
        data: {
            labels: entries.map(item => item[0]),
            datasets: [{
                label: "Packets",
                data: entries.map(item => item[1])
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false
        }
    });
}

/* ---------------- PACKET TABLE ---------------- */

function renderPackets(rows) {
    const recent = $("recent-packets");
    const all = $("all-packets");

    const html = (rows || []).map(packet => `
        <tr>
            <td>${escapeHTML(packet.time || packet.timestamp || "-")}</td>
            <td>${escapeHTML(packet.src || packet.source || "-")}</td>
            <td>${escapeHTML(packet.dst || packet.destination || "-")}</td>
            <td>${escapeHTML(packet.protocol || "-")}</td>
            <td>${escapeHTML(packet.size ?? packet.length ?? "-")}</td>
            <td>${escapeHTML(packet.flags || "-")}</td>
        </tr>
    `).join("");

    if (recent) recent.innerHTML = html || "<tr><td colspan='6'>No packets found.</td></tr>";
    if (all) all.innerHTML = html || "<tr><td colspan='6'>No packets found.</td></tr>";
}

/* ---------------- ALERTS ---------------- */

function renderAlerts(alerts) {
    const container = $("all-alerts");
    if (!container) return;

    if (!alerts || alerts.length === 0) {
        container.innerHTML = '<div class="empty-state">No threats detected.</div>';
        return;
    }

    container.innerHTML = alerts.map(alert => `
        <div class="alert-item">
            <strong>${escapeHTML(alert.title || alert.type || "Security finding")}</strong>
            <p>${escapeHTML(alert.description || alert.message || "")}</p>
        </div>
    `).join("");
}

/* ---------------- LOAD SAMPLE ---------------- */

async function loadSample() {
    try {
        const data = await api("/api/sample");
        currentData = data;

        renderMetrics(data);
        renderProtocols(data.protocols);
        renderDestinations(data.destinations);
        renderPackets(data.rows);
        renderAlerts(data.alerts);

        toast("Sample analysis loaded");
    } catch (error) {
        console.error(error);
        toast("Could not load sample: " + error.message);
    }
}

/* ---------------- PCAP UPLOAD ---------------- */

const uploadInput = $("pcap-upload");

if (uploadInput) {
    uploadInput.addEventListener("change", async event => {
        const file = event.target.files[0];
        if (!file) return;

        const formData = new FormData();
        formData.append("file", file);

        try {
            const data = await api("/api/upload", {
                method: "POST",
                body: formData
            });

            currentData = data;

            renderMetrics(data);
            renderProtocols(data.protocols);
            renderDestinations(data.destinations);
            renderPackets(data.rows);
            renderAlerts(data.alerts);

            toast("PCAP analysis completed");
        } catch (error) {
            toast("Upload failed: " + error.message);
        }

        uploadInput.value = "";
    });
}

/* ---------------- CSV EXPORT ---------------- */

const exportButton = $("export-csv");

if (exportButton) {
    exportButton.addEventListener("click", () => {
        if (!currentData?.rows?.length) {
            toast("No packet data available");
            return;
        }

        const headers = ["Time", "Source", "Destination", "Protocol", "Size", "Flags"];

        const csvRows = currentData.rows.map(packet => [
            packet.time || packet.timestamp || "",
            packet.src || packet.source || "",
            packet.dst || packet.destination || "",
            packet.protocol || "",
            packet.size ?? packet.length ?? "",
            packet.flags || ""
        ]);

        const csv = [headers, ...csvRows]
            .map(row => row.map(value =>
                `"${String(value).replace(/"/g, '""')}"`
            ).join(","))
            .join("\n");

        const blob = new Blob([csv], { type: "text/csv" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");

        link.href = url;
        link.download = "netsentry-report.csv";
        link.click();

        URL.revokeObjectURL(url);
        toast("CSV report exported");
    });
}

/* ==================================================
   LIVE NETWORK MONITOR
================================================== */

function renderLiveStats(data) {
    if ($("live-packets"))
        $("live-packets").textContent = data.total_packets ?? 0;

    if ($("live-bytes"))
        $("live-bytes").textContent = formatBytes(data.total_bytes ?? 0);

    if ($("live-sources"))
        $("live-sources").textContent =
            Object.keys(data.sources || {}).length;

    if ($("live-alerts"))
        $("live-alerts").textContent = data.alerts?.length || 0;

    const status = $("live-status");

    if (status) {
        status.textContent = data.running ? "MONITOR ONLINE" : "MONITOR OFFLINE";
        status.classList.toggle("online", !!data.running);
    }

    const startButton = $("start-live");
    const stopButton = $("stop-live");

    if (startButton) startButton.disabled = !!data.running;
    if (stopButton) stopButton.disabled = !data.running;

    /* Protocol statistics */

    const protocols = $("live-protocols");

    if (protocols) {
        const entries = Object.entries(data.protocols || {});

        protocols.innerHTML = entries.length
            ? entries.map(([name, count]) => `
                <div class="protocol-item">
                    <strong>${escapeHTML(name)}</strong>
                    <span>${escapeHTML(count)}</span>
                </div>
            `).join("")
            : "Waiting for packets...";
    }

    /* Recent packet feed */

    const packetFeed = $("live-packet-feed");

    if (packetFeed) {
const packets = data.recent_packets || data.packets || [];
        packetFeed.innerHTML = packets.length
            ? packets.slice().reverse().map(packet => `
                <tr>
                    <td>${escapeHTML(packet.time || packet.timestamp || "-")}</td>
                    <td>${escapeHTML(packet.src || packet.source || "-")}</td>
                    <td>${escapeHTML(packet.dst || packet.destination || "-")}</td>
                    <td>${escapeHTML(packet.protocol || "-")}</td>
                    <td>${escapeHTML(packet.size ?? packet.length ?? "-")}</td>
                </tr>
            `).join("")
            : "<tr><td colspan='5'>Waiting for packets...</td></tr>";
    }

    /* Live alerts */

    const alertFeed = $("live-alert-feed");

    if (alertFeed) {
        const alerts = data.alerts || [];

        alertFeed.innerHTML = alerts.length
            ? alerts.map(alert => `
                <div class="alert-item">
                    <strong>${escapeHTML(alert.title || alert.type || "Security finding")}</strong>
                    <p>${escapeHTML(alert.description || alert.message || "")}</p>
                </div>
            `).join("")
            : '<div class="empty-state">No live alerts yet.</div>';
    }
}

/* Refresh live statistics */

async function refreshLiveStats() {
    try {
        const data = await api("/api/live/stats");
        renderLiveStats(data);
    } catch (error) {
        console.error("Live statistics error:", error);
    }
}

/* Start monitoring */

async function startLiveMonitoring() {
    try {
        const data = await api("/api/live/start", {
            method: "POST"
        });

        toast(data.message || "Live monitoring started");

        await refreshLiveStats();

        if (livePolling) clearInterval(livePolling);

        livePolling = setInterval(refreshLiveStats, 1000);

    } catch (error) {
        toast("Start failed: " + error.message);
    }
}

/* Stop monitoring */

async function stopLiveMonitoring() {
    try {
        const data = await api("/api/live/stop", {
            method: "POST"
        });

        if (livePolling) {
            clearInterval(livePolling);
            livePolling = null;
        }

        await refreshLiveStats();

        toast(data.message || "Live monitoring stopped");

    } catch (error) {
        toast("Stop failed: " + error.message);
    }
}

/* Connect live buttons */

if ($("start-live")) {
    $("start-live").addEventListener("click", startLiveMonitoring);
}

if ($("stop-live")) {
    $("stop-live").addEventListener("click", stopLiveMonitoring);
}

/* Initial live status */

refreshLiveStats();

/* Load dashboard sample */

loadSample();
