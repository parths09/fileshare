#include "mainwindow.hpp"

#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QDesktopServices>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QMessageBox>
#include <QMimeData>
#include <QStandardPaths>
#include <QStyle>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>
#include <QVariantMap>

#include "net_ifaces.hpp"
#include "protocol.hpp"
#include "utils.hpp"

using namespace fileshare;

// ===================== FileDropZone =====================

FileDropZone::FileDropZone(QWidget* parent) : QFrame(parent) {
    setObjectName("dropZone");
    setAcceptDrops(true);
    setCursor(Qt::PointingHandCursor);
    setMinimumHeight(112);

    auto* layout = new QVBoxLayout(this);
    layout->setAlignment(Qt::AlignCenter);
    layout->setSpacing(4);
    layout->setContentsMargins(20, 16, 20, 16);

    icon_label_ = new QLabel("⬆", this);
    icon_label_->setAlignment(Qt::AlignCenter);
    icon_label_->setStyleSheet("font-size: 24px; color: #818CF8; background: transparent;");

    title_label_ = new QLabel("Drop a file here or click to browse", this);
    title_label_->setAlignment(Qt::AlignCenter);
    title_label_->setStyleSheet("font-size: 14px; font-weight: 600; color: #F8FAFC; background: transparent;");

    subtitle_label_ = new QLabel("Encrypted (X25519 + ChaCha20-Poly1305) & SHA-256 verified", this);
    subtitle_label_->setAlignment(Qt::AlignCenter);
    subtitle_label_->setStyleSheet("font-size: 12px; color: #94A3B8; background: transparent;");

    layout->addWidget(icon_label_);
    layout->addWidget(title_label_);
    layout->addWidget(subtitle_label_);
}

void FileDropZone::setSelectedFile(const QString& path) {
    QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile()) return;
    file_path_ = fi.absoluteFilePath();
    icon_label_->setText("📄");
    title_label_->setText(fi.fileName());
    subtitle_label_->setText(QString("%1  •  %2")
                                 .arg(QString::fromStdString(format_bytes(static_cast<uint64_t>(fi.size()))))
                                 .arg(fi.absolutePath()));
    emit fileSelected(file_path_);
}

void FileDropZone::browseFile() {
    QString path = QFileDialog::getOpenFileName(this, "Select File to Send",
                                                QStandardPaths::writableLocation(QStandardPaths::HomeLocation));
    if (!path.isEmpty()) {
        setSelectedFile(path);
    }
}

void FileDropZone::updateVisualState(bool dragging) {
    setProperty("dragging", dragging);
    style()->unpolish(this);
    style()->polish(this);
}

void FileDropZone::dragEnterEvent(QDragEnterEvent* event) {
    if (event->mimeData()->hasUrls()) {
        event->acceptProposedAction();
        updateVisualState(true);
    }
}

void FileDropZone::dragLeaveEvent(QDragLeaveEvent*) {
    updateVisualState(false);
}

void FileDropZone::dropEvent(QDropEvent* event) {
    updateVisualState(false);
    const auto urls = event->mimeData()->urls();
    if (!urls.isEmpty()) {
        QString local = urls.first().toLocalFile();
        if (!local.isEmpty()) {
            setSelectedFile(local);
        }
    }
}

void FileDropZone::mousePressEvent(QMouseEvent*) {
    browseFile();
}

// ===================== MainWindow =====================

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle("FileShare");
    resize(780, 680);
    setMinimumSize(660, 580);

    setupUi();
    applyTheme();
    refreshInterfaces();
    startPeerDiscovery();

    // Periodically auto-discover peers while on the Send tab so receivers appear automatically
    auto_discover_timer_ = new QTimer(this);
    connect(auto_discover_timer_, &QTimer::timeout, this, [this]() {
        if (stack_->currentIndex() == 0 && !send_busy_) {
            startPeerDiscovery();
        }
    });
    auto_discover_timer_->start(5000);
}

MainWindow::~MainWindow() {
    send_cancel_ = true;
    recv_cancel_ = true;
    if (send_thread_.joinable()) send_thread_.join();
    if (recv_thread_.joinable()) recv_thread_.join();
    if (discover_thread_.joinable()) discover_thread_.join();
}

void MainWindow::setupUi() {
    auto* central = new QWidget(this);
    auto* root = new QVBoxLayout(central);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(16);

    root->addWidget(buildHeader());

    stack_ = new QStackedWidget(this);
    stack_->addWidget(buildSendPage());
    stack_->addWidget(buildReceivePage());
    root->addWidget(stack_, 1);

    // Compact footer + collapsible activity log
    auto* footer_row = new QHBoxLayout();
    auto* badge = new QLabel("FSH3 v3  •  X25519 + ChaCha20-Poly1305  •  SHA-256 Verified  •  Resumable", this);
    badge->setObjectName("mutedLabel");

    toggle_log_btn_ = new QPushButton("Show Activity Log", this);
    toggle_log_btn_->setObjectName("ghostButton");
    toggle_log_btn_->setCheckable(true);
    connect(toggle_log_btn_, &QPushButton::toggled, this, [this](bool checked) {
        log_view_->setVisible(checked);
        toggle_log_btn_->setText(checked ? "Hide Activity Log" : "Show Activity Log");
    });

    footer_row->addWidget(badge);
    footer_row->addStretch();
    footer_row->addWidget(toggle_log_btn_);
    root->addLayout(footer_row);

    log_view_ = new QTextEdit(this);
    log_view_->setObjectName("logView");
    log_view_->setReadOnly(true);
    log_view_->setMaximumHeight(110);
    log_view_->setVisible(false);
    root->addWidget(log_view_);

    setCentralWidget(central);
}

QWidget* MainWindow::buildHeader() {
    auto* header = new QWidget(this);
    auto* row = new QHBoxLayout(header);
    row->setContentsMargins(0, 0, 0, 4);

    auto* brand_col = new QVBoxLayout();
    brand_col->setSpacing(2);
    auto* title_row = new QHBoxLayout();
    title_row->setSpacing(8);

    auto* title = new QLabel("FileShare", this);
    title->setObjectName("appTitle");
    auto* ver = new QLabel("v2.1", this);
    ver->setObjectName("versionPill");

    title_row->addWidget(title);
    title_row->addWidget(ver);
    title_row->addStretch();

    auto* sub = new QLabel("Fast LAN & Direct Ethernet Cable Transfer", this);
    sub->setObjectName("mutedLabel");

    brand_col->addLayout(title_row);
    brand_col->addWidget(sub);

    // Segmented Send / Receive switcher
    auto* seg = new QFrame(this);
    seg->setObjectName("segmentedBox");
    auto* seg_layout = new QHBoxLayout(seg);
    seg_layout->setContentsMargins(4, 4, 4, 4);
    seg_layout->setSpacing(4);

    tab_send_btn_ = new QPushButton("Send", seg);
    tab_send_btn_->setObjectName("segBtn");
    tab_send_btn_->setCheckable(true);
    tab_send_btn_->setChecked(true);

    tab_recv_btn_ = new QPushButton("Receive", seg);
    tab_recv_btn_->setObjectName("segBtn");
    tab_recv_btn_->setCheckable(true);

    connect(tab_send_btn_, &QPushButton::clicked, this, [this]() { switchTab(0); });
    connect(tab_recv_btn_, &QPushButton::clicked, this, [this]() { switchTab(1); });

    seg_layout->addWidget(tab_send_btn_);
    seg_layout->addWidget(tab_recv_btn_);

    row->addLayout(brand_col);
    row->addStretch();
    row->addWidget(seg);
    return header;
}

QWidget* MainWindow::buildSendPage() {
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(14);

    // 1. File drop zone
    drop_zone_ = new FileDropZone(this);
    layout->addWidget(drop_zone_);

    // 2. Destination card
    auto* peer_card = new QFrame(this);
    peer_card->setObjectName("card");
    auto* pc_layout = new QVBoxLayout(peer_card);
    pc_layout->setContentsMargins(16, 14, 16, 14);
    pc_layout->setSpacing(10);

    auto* peer_hdr = new QHBoxLayout();
    auto* peer_title = new QLabel("Destination Peer", peer_card);
    peer_title->setObjectName("cardTitle");
    discovery_status_ = new QLabel("Scanning...", peer_card);
    discovery_status_->setObjectName("mutedLabel");
    refresh_peers_btn_ = new QPushButton("↻ Scan Peers", peer_card);
    refresh_peers_btn_->setObjectName("secondaryButton");
    connect(refresh_peers_btn_, &QPushButton::clicked, this, &MainWindow::startPeerDiscovery);

    peer_hdr->addWidget(peer_title);
    peer_hdr->addSpacing(8);
    peer_hdr->addWidget(discovery_status_);
    peer_hdr->addStretch();
    peer_hdr->addWidget(refresh_peers_btn_);
    pc_layout->addLayout(peer_hdr);

    peer_list_ = new QListWidget(peer_card);
    peer_list_->setObjectName("peerList");
    peer_list_->setMaximumHeight(92);
    connect(peer_list_, &QListWidget::itemClicked, this, &MainWindow::onPeerItemClicked);
    pc_layout->addWidget(peer_list_);

    // Manual IP + port + Direct Ethernet options
    auto* manual_row = new QHBoxLayout();
    manual_row->setSpacing(8);
    target_ip_edit_ = new QLineEdit(peer_card);
    target_ip_edit_->setPlaceholderText("Or enter IPv4 / IPv6 link-local (e.g. 192.168.1.42 or fe80::...%eth0)");
    send_port_spin_ = new QSpinBox(peer_card);
    send_port_spin_->setRange(1, 65535);
    send_port_spin_->setValue(kDefaultTcpPort);
    send_port_spin_->setPrefix("Port ");
    send_port_spin_->setFixedWidth(115);

    manual_row->addWidget(target_ip_edit_, 1);
    manual_row->addWidget(send_port_spin_);
    pc_layout->addLayout(manual_row);

    auto* opts_row = new QHBoxLayout();
    send_direct_chk_ = new QCheckBox("Direct Ethernet Cable Mode (IPv6 link-local, no router needed)", peer_card);
    send_iface_combo_ = new QComboBox(peer_card);
    send_iface_combo_->setFixedWidth(170);
    connect(send_direct_chk_, &QCheckBox::toggled, this, [this](bool) { startPeerDiscovery(); });

    opts_row->addWidget(send_direct_chk_);
    opts_row->addStretch();
    opts_row->addWidget(new QLabel("NIC:", peer_card));
    opts_row->addWidget(send_iface_combo_);
    pc_layout->addLayout(opts_row);

    layout->addWidget(peer_card);

    // 3. Progress & action card
    auto* action_card = new QFrame(this);
    action_card->setObjectName("card");
    auto* ac_layout = new QVBoxLayout(action_card);
    ac_layout->setContentsMargins(16, 14, 16, 14);
    ac_layout->setSpacing(10);

    auto* status_row = new QHBoxLayout();
    send_status_label_ = new QLabel("Ready to send", action_card);
    send_status_label_->setObjectName("cardTitle");
    send_metrics_label_ = new QLabel("", action_card);
    send_metrics_label_->setObjectName("mutedLabel");
    status_row->addWidget(send_status_label_);
    status_row->addStretch();
    status_row->addWidget(send_metrics_label_);
    ac_layout->addLayout(status_row);

    send_progress_ = new QProgressBar(action_card);
    send_progress_->setRange(0, 1000);
    send_progress_->setValue(0);
    send_progress_->setTextVisible(false);
    send_progress_->setFixedHeight(10);
    ac_layout->addWidget(send_progress_);

    auto* btn_row = new QHBoxLayout();
    send_btn_ = new QPushButton("Send File", action_card);
    send_btn_->setObjectName("primaryButton");
    send_btn_->setMinimumHeight(40);

    send_cancel_btn_ = new QPushButton("Cancel", action_card);
    send_cancel_btn_->setObjectName("dangerButton");
    send_cancel_btn_->setMinimumHeight(40);
    send_cancel_btn_->setEnabled(false);

    connect(send_btn_, &QPushButton::clicked, this, &MainWindow::onSendClicked);
    connect(send_cancel_btn_, &QPushButton::clicked, this, &MainWindow::onSendCancelClicked);

    btn_row->addWidget(send_btn_, 1);
    btn_row->addWidget(send_cancel_btn_);
    ac_layout->addLayout(btn_row);

    layout->addWidget(action_card);
    return page;
}

QWidget* MainWindow::buildReceivePage() {
    auto* page = new QWidget(this);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(14);

    // 1. Save folder & identity card
    auto* cfg_card = new QFrame(this);
    cfg_card->setObjectName("card");
    auto* cfg = new QVBoxLayout(cfg_card);
    cfg->setContentsMargins(16, 14, 16, 14);
    cfg->setSpacing(12);

    auto* dir_title = new QLabel("Save Incoming Files To", cfg_card);
    dir_title->setObjectName("cardTitle");
    cfg->addWidget(dir_title);

    auto* dir_row = new QHBoxLayout();
    dir_row->setSpacing(8);
    save_dir_edit_ = new QLineEdit(cfg_card);
    QString dl = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    if (dl.isEmpty()) dl = QStandardPaths::writableLocation(QStandardPaths::HomeLocation);
    save_dir_edit_->setText(dl);

    auto* browse_btn = new QPushButton("Browse...", cfg_card);
    browse_btn->setObjectName("secondaryButton");
    connect(browse_btn, &QPushButton::clicked, this, &MainWindow::onBrowseSaveDir);

    open_dir_btn_ = new QPushButton("Open Folder", cfg_card);
    open_dir_btn_->setObjectName("secondaryButton");
    connect(open_dir_btn_, &QPushButton::clicked, this, &MainWindow::onOpenSaveDir);

    dir_row->addWidget(save_dir_edit_, 1);
    dir_row->addWidget(browse_btn);
    dir_row->addWidget(open_dir_btn_);
    cfg->addLayout(dir_row);

    // Local IP / Link-local display
    auto* addr_box = new QFrame(cfg_card);
    addr_box->setObjectName("infoBanner");
    auto* addr_row = new QHBoxLayout(addr_box);
    addr_row->setContentsMargins(12, 8, 12, 8);
    local_addr_label_ = new QLabel("Detecting local network addresses...", addr_box);
    local_addr_label_->setStyleSheet("color: #E2E8F0; font-size: 12px; background: transparent;");
    local_addr_label_->setTextInteractionFlags(Qt::TextSelectableByMouse);

    copy_addr_btn_ = new QPushButton("Copy IP", addr_box);
    copy_addr_btn_->setObjectName("secondaryButton");
    connect(copy_addr_btn_, &QPushButton::clicked, this, &MainWindow::onCopyAddressClicked);

    auto* refresh_nic_btn = new QPushButton("↻", addr_box);
    refresh_nic_btn->setObjectName("secondaryButton");
    refresh_nic_btn->setFixedWidth(34);
    refresh_nic_btn->setToolTip("Refresh network interfaces");
    connect(refresh_nic_btn, &QPushButton::clicked, this, &MainWindow::refreshInterfaces);

    addr_row->addWidget(local_addr_label_, 1);
    addr_row->addWidget(copy_addr_btn_);
    addr_row->addWidget(refresh_nic_btn);
    cfg->addWidget(addr_box);

    // Receive options
    auto* opt1 = new QHBoxLayout();
    recv_direct_chk_ = new QCheckBox("Direct Ethernet Cable Mode (IPv6 link-local)", cfg_card);
    recv_iface_combo_ = new QComboBox(cfg_card);
    recv_iface_combo_->setFixedWidth(170);
    connect(recv_direct_chk_, &QCheckBox::toggled, this, [this](bool) { updateLocalAddressDisplay(); });
    connect(recv_iface_combo_, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int) { updateLocalAddressDisplay(); });

    opt1->addWidget(recv_direct_chk_);
    opt1->addStretch();
    opt1->addWidget(new QLabel("NIC:", cfg_card));
    opt1->addWidget(recv_iface_combo_);
    cfg->addLayout(opt1);

    auto* opt2 = new QHBoxLayout();
    auto_accept_chk_ = new QCheckBox("Auto-accept incoming files without confirmation prompt", cfg_card);
    recv_port_spin_ = new QSpinBox(cfg_card);
    recv_port_spin_->setRange(1, 65535);
    recv_port_spin_->setValue(kDefaultTcpPort);
    recv_port_spin_->setPrefix("Port ");
    recv_port_spin_->setFixedWidth(115);

    opt2->addWidget(auto_accept_chk_);
    opt2->addStretch();
    opt2->addWidget(recv_port_spin_);
    cfg->addLayout(opt2);

    keep_partial_chk_ = new QCheckBox("Keep partial file to resume if interrupted (unchecked = auto-delete incomplete files)", cfg_card);
    keep_partial_chk_->setChecked(false);
    cfg->addWidget(keep_partial_chk_);

    layout->addWidget(cfg_card);

    // 2. Receive status & action card
    auto* status_card = new QFrame(this);
    status_card->setObjectName("card");
    auto* sc = new QVBoxLayout(status_card);
    sc->setContentsMargins(16, 14, 16, 14);
    sc->setSpacing(10);

    auto* srow = new QHBoxLayout();
    recv_status_label_ = new QLabel("Idle — click Start Listening to accept files", status_card);
    recv_status_label_->setObjectName("cardTitle");
    recv_metrics_label_ = new QLabel("", status_card);
    recv_metrics_label_->setObjectName("mutedLabel");
    srow->addWidget(recv_status_label_);
    srow->addStretch();
    srow->addWidget(recv_metrics_label_);
    sc->addLayout(srow);

    recv_progress_ = new QProgressBar(status_card);
    recv_progress_->setRange(0, 1000);
    recv_progress_->setValue(0);
    recv_progress_->setTextVisible(false);
    recv_progress_->setFixedHeight(10);
    sc->addWidget(recv_progress_);

    recv_toggle_btn_ = new QPushButton("Start Listening", status_card);
    recv_toggle_btn_->setObjectName("primaryButton");
    recv_toggle_btn_->setMinimumHeight(42);
    connect(recv_toggle_btn_, &QPushButton::clicked, this, &MainWindow::onReceiveToggleClicked);
    sc->addWidget(recv_toggle_btn_);

    layout->addWidget(status_card);
    layout->addStretch();
    return page;
}

void MainWindow::applyTheme() {
    setStyleSheet(R"(
        QMainWindow, QWidget {
            background-color: #0F172A;
            color: #F8FAFC;
            font-family: "Inter", "Segoe UI", "Ubuntu", "Cantarell", sans-serif;
            font-size: 13px;
        }
        #appTitle {
            font-size: 22px;
            font-weight: 700;
            color: #F8FAFC;
        }
        #versionPill {
            background-color: #1E293B;
            color: #818CF8;
            border: 1px solid #334155;
            border-radius: 10px;
            padding: 2px 8px;
            font-size: 11px;
            font-weight: 600;
        }
        #mutedLabel {
            color: #94A3B8;
            font-size: 12px;
        }
        #segmentedBox {
            background-color: #1E293B;
            border: 1px solid #334155;
            border-radius: 12px;
        }
        #segBtn {
            background: transparent;
            color: #94A3B8;
            border: none;
            border-radius: 8px;
            padding: 8px 22px;
            font-weight: 600;
        }
        #segBtn:checked {
            background-color: #4F46E5;
            color: #FFFFFF;
        }
        #segBtn:hover:!checked {
            color: #F8FAFC;
        }
        #card {
            background-color: #1E293B;
            border: 1px solid #334155;
            border-radius: 14px;
        }
        #cardTitle {
            font-size: 14px;
            font-weight: 600;
            color: #F8FAFC;
            background: transparent;
        }
        #dropZone {
            background-color: #1E293B;
            border: 2px dashed #475569;
            border-radius: 14px;
        }
        #dropZone:hover, #dropZone[dragging="true"] {
            border-color: #818CF8;
            background-color: #1E2542;
        }
        #infoBanner {
            background-color: #0F172A;
            border: 1px solid #334155;
            border-radius: 10px;
        }
        QLineEdit, QSpinBox, QComboBox {
            background-color: #0F172A;
            color: #F8FAFC;
            border: 1px solid #334155;
            border-radius: 8px;
            padding: 7px 10px;
        }
        QLineEdit:focus, QSpinBox:focus, QComboBox:focus {
            border-color: #6366F1;
        }
        #peerList {
            background-color: #0F172A;
            border: 1px solid #334155;
            border-radius: 10px;
            padding: 4px;
            outline: none;
        }
        #peerList::item {
            padding: 8px 10px;
            border-radius: 6px;
            color: #E2E8F0;
        }
        #peerList::item:selected {
            background-color: #312E81;
            color: #FFFFFF;
        }
        #peerList::item:hover:!selected {
            background-color: #1E293B;
        }
        #primaryButton {
            background-color: #4F46E5;
            color: #FFFFFF;
            border: none;
            border-radius: 10px;
            padding: 8px 18px;
            font-weight: 600;
            font-size: 14px;
        }
        #primaryButton:hover {
            background-color: #6366F1;
        }
        #primaryButton:disabled {
            background-color: #334155;
            color: #64748B;
        }
        #secondaryButton {
            background-color: #334155;
            color: #F1F5F9;
            border: none;
            border-radius: 8px;
            padding: 6px 12px;
            font-weight: 500;
        }
        #secondaryButton:hover {
            background-color: #475569;
        }
        #dangerButton {
            background-color: #E11D48;
            color: #FFFFFF;
            border: none;
            border-radius: 10px;
            padding: 8px 18px;
            font-weight: 600;
        }
        #dangerButton:hover {
            background-color: #F43F5E;
        }
        #dangerButton:disabled {
            background-color: #334155;
            color: #64748B;
        }
        #ghostButton {
            background: transparent;
            color: #94A3B8;
            border: none;
            padding: 4px 8px;
            font-size: 12px;
        }
        #ghostButton:hover {
            color: #F8FAFC;
        }
        QProgressBar {
            background-color: #0F172A;
            border: none;
            border-radius: 5px;
        }
        QProgressBar::chunk {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #6366F1, stop:1 #06B6D4);
            border-radius: 5px;
        }
        QCheckBox {
            spacing: 8px;
            color: #E2E8F0;
            background: transparent;
        }
        #logView {
            background-color: #020617;
            color: #CBD5E1;
            border: 1px solid #334155;
            border-radius: 10px;
            font-family: monospace;
            font-size: 11px;
            padding: 6px;
        }
    )");
}

void MainWindow::switchTab(int index) {
    stack_->setCurrentIndex(index);
    tab_send_btn_->setChecked(index == 0);
    tab_recv_btn_->setChecked(index == 1);
    if (index == 1) updateLocalAddressDisplay();
}

void MainWindow::appendLog(const QString& line) {
    QString ts = QDateTime::currentDateTime().toString("HH:mm:ss");
    log_view_->append(QString("[%1] %2").arg(ts, line));
}

void MainWindow::refreshInterfaces() {
    auto ifaces = list_interfaces();
    auto populate = [&](QComboBox* cb) {
        QString prev = cb->currentData().toString();
        cb->blockSignals(true);
        cb->clear();
        cb->addItem("Auto", "");
        for (const auto& iface : ifaces) {
            if (iface.is_loopback) continue;
            QString kind = iface.is_wireless ? "Wi-Fi" : "Ethernet";
            QString label = QString("%1 (%2)").arg(QString::fromStdString(iface.name), kind);
            cb->addItem(label, QString::fromStdString(iface.name));
        }
        int idx = cb->findData(prev);
        if (idx >= 0) cb->setCurrentIndex(idx);
        cb->blockSignals(false);
    };
    populate(send_iface_combo_);
    populate(recv_iface_combo_);
    updateLocalAddressDisplay();
}

void MainWindow::updateLocalAddressDisplay() {
    std::string chosen = recv_iface_combo_->currentData().toString().toStdString();
    bool direct = recv_direct_chk_->isChecked();
    std::optional<NetInterface> active;
    if (!chosen.empty()) {
        active = find_interface(chosen);
    } else if (direct) {
        active = pick_direct_ethernet_interface();
    } else {
        for (const auto& iface : list_interfaces()) {
            if (!iface.is_loopback && iface.is_up && iface.is_running &&
                (!iface.ipv4.empty() || !iface.ipv6_link_local.empty())) {
                active = iface;
                break;
            }
        }
    }

    if (!active.has_value()) {
        local_addr_label_->setText(direct
                                       ? "No active wired Ethernet link detected (plug in cable & click ↻)"
                                       : "No active network interface detected (loopback: 127.0.0.1)");
        local_addr_label_->setProperty("copyValue", "127.0.0.1");
        return;
    }

    QString primary;
    if (direct && !active->ipv6_link_local.empty()) {
        primary = QString::fromStdString(active->ipv6_link_local + "%" + active->name);
    } else if (!active->ipv4.empty()) {
        primary = QString::fromStdString(active->ipv4);
    } else {
        primary = QString::fromStdString(active->ipv6_link_local + "%" + active->name);
    }

    QString details = QString("Interface %1:  %2").arg(QString::fromStdString(active->name), primary);
    if (!active->ipv4.empty() && !active->ipv6_link_local.empty()) {
        QString secondary = (direct) ? QString::fromStdString(active->ipv4)
                                     : QString::fromStdString(active->ipv6_link_local + "%" + active->name);
        details += QString("  (alt: %1)").arg(secondary);
    }
    local_addr_label_->setText(details);
    local_addr_label_->setProperty("copyValue", primary);
}

void MainWindow::onCopyAddressClicked() {
    QString val = local_addr_label_->property("copyValue").toString();
    if (!val.isEmpty()) {
        QApplication::clipboard()->setText(val);
        appendLog("Copied address to clipboard: " + val);
        copy_addr_btn_->setText("Copied!");
        auto* t = new QTimer(this);
        t->setSingleShot(true);
        connect(t, &QTimer::timeout, this, [this, t]() {
            copy_addr_btn_->setText("Copy IP");
            t->deleteLater();
        });
        t->start(1200);
    }
}

void MainWindow::startPeerDiscovery() {
    if (discover_busy_.exchange(true)) return;
    if (discover_thread_.joinable()) discover_thread_.join();

    discovery_status_->setText("Scanning LAN & Ethernet...");
    refresh_peers_btn_->setEnabled(false);

    std::string iface = send_iface_combo_->currentData().toString().toStdString();
    bool direct = send_direct_chk_->isChecked();

    discover_thread_ = std::thread([this, iface, direct]() {
        auto peers = discover_peers(2000, iface, direct, kDefaultUdpPort);
        QVector<QVariantMap> list;
        for (const auto& p : peers) {
            QVariantMap m;
            m["hostname"] = QString::fromStdString(p.hostname);
            m["address"] = QString::fromStdString(p.address);
            m["port"] = static_cast<int>(p.tcp_port);
            m["ipv6"] = p.is_ipv6;
            list.push_back(m);
        }
        discover_busy_ = false;
        QMetaObject::invokeMethod(
            this, [this, list]() { onPeersDiscovered(list); }, Qt::QueuedConnection);
    });
}

void MainWindow::onPeersDiscovered(const QVector<QVariantMap>& peers) {
    refresh_peers_btn_->setEnabled(true);
    peer_list_->clear();

    if (peers.isEmpty()) {
        discovery_status_->setText("No receivers found (you can still enter an IP below)");
        auto* empty_item = new QListWidgetItem("No active receivers discovered — start Receive on the other laptop or type its IP.");
        empty_item->setFlags(Qt::NoItemFlags);
        peer_list_->addItem(empty_item);
        return;
    }

    discovery_status_->setText(QString("Found %1 peer(s) — click to select").arg(peers.size()));
    for (const auto& p : peers) {
        QString tag = p["ipv6"].toBool() ? "IPv6 Link-Local" : "LAN IPv4";
        QString text = QString("%1   •   %2:%3   [%4]")
                           .arg(p["hostname"].toString(), p["address"].toString())
                           .arg(p["port"].toInt())
                           .arg(tag);
        auto* item = new QListWidgetItem(text);
        item->setData(Qt::UserRole, p["address"].toString());
        item->setData(Qt::UserRole + 1, p["port"].toInt());
        peer_list_->addItem(item);
    }

    if (peers.size() == 1 && target_ip_edit_->text().trimmed().isEmpty()) {
        peer_list_->setCurrentRow(0);
        onPeerItemClicked(peer_list_->item(0));
    }
}

void MainWindow::onPeerItemClicked(QListWidgetItem* item) {
    QString addr = item->data(Qt::UserRole).toString();
    int port = item->data(Qt::UserRole + 1).toInt();
    if (!addr.isEmpty()) {
        target_ip_edit_->setText(addr);
        if (port > 0) send_port_spin_->setValue(port);
    }
}

void MainWindow::onSendClicked() {
    if (send_busy_) return;

    QString filepath = drop_zone_->selectedFile();
    if (filepath.isEmpty()) {
        QMessageBox::warning(this, "No File Selected", "Please select or drop a file to send first.");
        return;
    }

    QString host = target_ip_edit_->text().trimmed();
    if (host.isEmpty()) {
        QMessageBox::warning(this, "No Destination",
                             "Select a discovered peer or enter the receiver's IP address.");
        return;
    }

    if (send_thread_.joinable()) send_thread_.join();
    send_busy_ = true;
    send_cancel_ = false;

    send_btn_->setEnabled(false);
    send_cancel_btn_->setEnabled(true);
    send_progress_->setValue(0);
    send_status_label_->setText("Hashing file (SHA-256)...");
    send_metrics_label_->setText("");
    appendLog("Starting send: " + filepath + " -> " + host);

    SendOptions opts;
    opts.filepath = filepath.toStdString();
    opts.target_host = host.toStdString();
    opts.port = static_cast<uint16_t>(send_port_spin_->value());
    opts.iface = send_iface_combo_->currentData().toString().toStdString();
    opts.direct_mode = send_direct_chk_->isChecked();
    opts.quiet = true;
    opts.install_signal_handlers = false;
    opts.external_cancel = &send_cancel_;
    opts.on_progress = [this](const TransferProgress& p) {
        QString phase = QString::fromStdString(p.phase);
        QMetaObject::invokeMethod(
            this,
            [this, phase, p]() {
                onSendProgress(phase, p.bytes_done, p.total_bytes, p.speed_mib_s,
                               p.eta_seconds, p.resumed, p.resumed_offset);
            },
            Qt::QueuedConnection);
    };

    send_thread_ = std::thread([this, opts]() {
        TransferStats s = send_file(opts);
        send_busy_ = false;
        QMetaObject::invokeMethod(
            this,
            [this, s]() {
                onSendFinished(s.success, s.already_complete, QString::fromStdString(s.sha256_hex),
                               s.bytes_transferred, s.transfer_seconds, s.throughput_mib_s,
                               QString::fromStdString(s.error));
            },
            Qt::QueuedConnection);
    });
}

void MainWindow::onSendCancelClicked() {
    send_cancel_ = true;
    send_status_label_->setText("Cancelling...");
    send_cancel_btn_->setEnabled(false);
}

void MainWindow::onSendProgress(const QString& phase, qulonglong done, qulonglong total,
                                double speed_mib_s, double eta_sec, bool resumed, qulonglong r_off) {
    if (phase == "hashing") {
        send_status_label_->setText("Computing SHA-256 checksum...");
        return;
    }
    if (phase == "connecting") {
        send_status_label_->setText("Connecting to peer...");
        return;
    }
    if (phase == "waiting_accept") {
        send_status_label_->setText("Waiting for receiver to accept...");
        return;
    }
    if (phase == "verifying") {
        send_progress_->setValue(1000);
        send_status_label_->setText("Verifying end-to-end SHA-256...");
        return;
    }
    int permille = (total == 0) ? 1000 : static_cast<int>((static_cast<double>(done) / static_cast<double>(total)) * 1000.0);
    send_progress_->setValue(permille);
    QString prefix = resumed
                         ? QString("Resumed from %1 — Sending").arg(QString::fromStdString(format_bytes(r_off)))
                         : "Sending";
    send_status_label_->setText(QString("%1 (%2%)").arg(prefix).arg(permille / 10.0, 0, 'f', 1));
    send_metrics_label_->setText(QString("%1 / %2  •  %3 MiB/s  •  ETA %4")
                                     .arg(QString::fromStdString(format_bytes(done)),
                                          QString::fromStdString(format_bytes(total)))
                                     .arg(speed_mib_s, 0, 'f', 2)
                                     .arg(QString::fromStdString(format_duration(eta_sec))));
}

void MainWindow::onSendFinished(bool success, bool already_complete, const QString& sha256,
                                qulonglong bytes, double secs, double speed, const QString& error) {
    send_btn_->setEnabled(true);
    send_cancel_btn_->setEnabled(false);
    if (success) {
        send_progress_->setValue(1000);
        if (already_complete) {
            send_status_label_->setText("✓ Receiver already has an identical SHA-256 verified file");
            send_metrics_label_->setText("0 B transferred (skipped)");
        } else {
            send_status_label_->setText(QString("✓ Sent & SHA-256 verified (%1...)").arg(sha256.left(16)));
            send_metrics_label_->setText(QString("%1 in %2s (%3 MiB/s)")
                                             .arg(QString::fromStdString(format_bytes(bytes)))
                                             .arg(secs, 0, 'f', 2)
                                             .arg(speed, 0, 'f', 2));
        }
        appendLog("Send succeeded. SHA-256=" + sha256);
    } else {
        send_status_label_->setText("✗ " + error);
        appendLog("Send failed: " + error);
    }
}

void MainWindow::onBrowseSaveDir() {
    QString dir = QFileDialog::getExistingDirectory(this, "Choose Destination Folder", save_dir_edit_->text());
    if (!dir.isEmpty()) save_dir_edit_->setText(dir);
}

void MainWindow::onOpenSaveDir() {
    QDesktopServices::openUrl(QUrl::fromLocalFile(save_dir_edit_->text()));
}

void MainWindow::onReceiveToggleClicked() {
    if (recv_busy_) {
        recv_cancel_ = true;
        recv_status_label_->setText("Stopping listener...");
        recv_toggle_btn_->setEnabled(false);
        return;
    }

    QString dir = save_dir_edit_->text().trimmed();
    if (dir.isEmpty()) {
        QMessageBox::warning(this, "Invalid Folder", "Please select a destination folder.");
        return;
    }

    if (recv_thread_.joinable()) recv_thread_.join();
    recv_busy_ = true;
    recv_cancel_ = false;

    recv_toggle_btn_->setText("Stop Listening");
    recv_toggle_btn_->setObjectName("dangerButton");
    recv_toggle_btn_->style()->unpolish(recv_toggle_btn_);
    recv_toggle_btn_->style()->polish(recv_toggle_btn_);

    recv_progress_->setValue(0);
    recv_status_label_->setText("Starting listener & discovery beacon...");
    recv_metrics_label_->setText("");
    appendLog("Listening for incoming file into " + dir);

    ReceiveOptions opts;
    opts.save_dir = dir.toStdString();
    opts.port = static_cast<uint16_t>(recv_port_spin_->value());
    opts.iface = recv_iface_combo_->currentData().toString().toStdString();
    opts.direct_mode = recv_direct_chk_->isChecked();
    opts.auto_accept = auto_accept_chk_->isChecked();
    opts.keep_partial = keep_partial_chk_->isChecked();
    opts.enable_beacon = true;
    opts.quiet = true;
    opts.install_signal_handlers = false;
    opts.external_cancel = &recv_cancel_;

    opts.on_progress = [this](const TransferProgress& p) {
        QString phase = QString::fromStdString(p.phase);
        QMetaObject::invokeMethod(
            this,
            [this, phase, p]() {
                onReceiveProgress(phase, p.bytes_done, p.total_bytes, p.speed_mib_s,
                                  p.eta_seconds, p.resumed, p.resumed_offset);
            },
            Qt::QueuedConnection);
    };

    opts.on_accept_prompt = [this](const std::string& fn, uint64_t sz,
                                   const std::string& sha, const std::string& sas) -> bool {
        bool accepted = false;
        QMetaObject::invokeMethod(
            this, "promptIncomingAccept", Qt::BlockingQueuedConnection,
            Q_RETURN_ARG(bool, accepted),
            Q_ARG(QString, QString::fromStdString(fn)),
            Q_ARG(qulonglong, static_cast<qulonglong>(sz)),
            Q_ARG(QString, QString::fromStdString(sha)),
            Q_ARG(QString, QString::fromStdString(sas)));
        return accepted;
    };

    recv_thread_ = std::thread([this, opts]() {
        TransferStats s = receive_file(opts);
        recv_busy_ = false;
        QMetaObject::invokeMethod(
            this,
            [this, s]() {
                onReceiveFinished(s.success, s.already_complete,
                                  QString::fromStdString(s.filename),
                                  QString::fromStdString(s.saved_path),
                                  QString::fromStdString(s.sha256_hex),
                                  s.bytes_transferred, s.transfer_seconds,
                                  s.throughput_mib_s, QString::fromStdString(s.error));
            },
            Qt::QueuedConnection);
    });
}

bool MainWindow::promptIncomingAccept(const QString& filename, qulonglong file_size,
                                      const QString& sha256, const QString& sas_code) {
    QString sec = sas_code.isEmpty()
                      ? "Unencrypted"
                      : QString("Encrypted (X25519 + ChaCha20-Poly1305)  •  Code: %1").arg(sas_code);
    QString msg = QString("Incoming file:\n\n"
                          "Name: %1\n"
                          "Size: %2\n"
                          "SHA-256: %3...\n"
                          "Security: %4\n\n"
                          "Accept transfer?")
                      .arg(filename,
                           QString::fromStdString(format_bytes(file_size)),
                           sha256.left(24),
                           sec);
    auto reply = QMessageBox::question(this, "Incoming File Transfer", msg,
                                       QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes);
    return reply == QMessageBox::Yes;
}

void MainWindow::onReceiveProgress(const QString& phase, qulonglong done, qulonglong total,
                                   double speed_mib_s, double eta_sec, bool resumed, qulonglong r_off) {
    if (phase == "listening") {
        recv_status_label_->setText("Listening & broadcasting presence — waiting for sender...");
        return;
    }
    if (phase == "waiting_accept") {
        recv_status_label_->setText("Incoming transfer — awaiting confirmation...");
        return;
    }
    if (phase == "verifying") {
        recv_progress_->setValue(1000);
        recv_status_label_->setText("Verifying full-file SHA-256...");
        return;
    }
    int permille = (total == 0) ? 1000 : static_cast<int>((static_cast<double>(done) / static_cast<double>(total)) * 1000.0);
    recv_progress_->setValue(permille);
    QString prefix = resumed
                         ? QString("Resumed from %1 — Receiving").arg(QString::fromStdString(format_bytes(r_off)))
                         : "Receiving";
    recv_status_label_->setText(QString("%1 (%2%)").arg(prefix).arg(permille / 10.0, 0, 'f', 1));
    recv_metrics_label_->setText(QString("%1 / %2  •  %3 MiB/s  •  ETA %4")
                                     .arg(QString::fromStdString(format_bytes(done)),
                                          QString::fromStdString(format_bytes(total)))
                                     .arg(speed_mib_s, 0, 'f', 2)
                                     .arg(QString::fromStdString(format_duration(eta_sec))));
}

void MainWindow::onReceiveFinished(bool success, bool already_complete, const QString& filename,
                                   const QString& saved_path, const QString& sha256,
                                   qulonglong bytes, double secs, double speed, const QString& error) {
    recv_toggle_btn_->setEnabled(true);
    recv_toggle_btn_->setText("Start Listening");
    recv_toggle_btn_->setObjectName("primaryButton");
    recv_toggle_btn_->style()->unpolish(recv_toggle_btn_);
    recv_toggle_btn_->style()->polish(recv_toggle_btn_);

    if (success) {
        recv_progress_->setValue(1000);
        if (already_complete) {
            recv_status_label_->setText(QString("✓ %1 already exists (SHA-256 matched)").arg(filename));
            recv_metrics_label_->setText("Skipped transfer");
        } else {
            recv_status_label_->setText(QString("✓ Saved %1 • SHA-256 verified (%2...)").arg(filename, sha256.left(16)));
            recv_metrics_label_->setText(QString("%1 in %2s (%3 MiB/s)")
                                             .arg(QString::fromStdString(format_bytes(bytes)))
                                             .arg(secs, 0, 'f', 2)
                                             .arg(speed, 0, 'f', 2));
        }
        appendLog("Received & verified: " + saved_path + " (SHA-256=" + sha256 + ")");
    } else {
        recv_status_label_->setText(error == "Cancelled" ? "Stopped listening" : ("✗ " + error));
        appendLog("Receive ended: " + error);
    }
}
