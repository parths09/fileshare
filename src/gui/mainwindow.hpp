#pragma once

#include <QCheckBox>
#include <QComboBox>
#include <QFrame>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QProgressBar>
#include <QPushButton>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTextEdit>
#include <QTimer>
#include <atomic>
#include <memory>
#include <thread>
#include <vector>

#include "discovery.hpp"
#include "transfer.hpp"

class FileDropZone : public QFrame {
    Q_OBJECT
public:
    explicit FileDropZone(QWidget* parent = nullptr);
    void setSelectedFile(const QString& path);
    QString selectedFile() const { return file_path_; }

signals:
    void fileSelected(const QString& path);

protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dragLeaveEvent(QDragLeaveEvent* event) override;
    void dropEvent(QDropEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;

private:
    void browseFile();
    void updateVisualState(bool dragging);

    QString file_path_;
    QLabel* icon_label_;
    QLabel* title_label_;
    QLabel* subtitle_label_;
};

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

private slots:
    void switchTab(int index);
    void refreshInterfaces();
    void startPeerDiscovery();
    void onPeersDiscovered(const QVector<QVariantMap>& peers);
    void onPeerItemClicked(QListWidgetItem* item);

    void onSendClicked();
    void onSendCancelClicked();
    void onReceiveToggleClicked();
    void onBrowseSaveDir();
    void onOpenSaveDir();
    void onCopyAddressClicked();

    void onSendProgress(const QString& phase, qulonglong done, qulonglong total,
                        double speed_mib_s, double eta_sec, bool resumed, qulonglong r_off);
    void onSendFinished(bool success, bool already_complete, const QString& sha256,
                        qulonglong bytes, double secs, double speed, const QString& error);

    void onReceiveProgress(const QString& phase, qulonglong done, qulonglong total,
                           double speed_mib_s, double eta_sec, bool resumed, qulonglong r_off);
    void onReceiveFinished(bool success, bool already_complete, const QString& filename,
                           const QString& saved_path, const QString& sha256,
                           qulonglong bytes, double secs, double speed, const QString& error);

    bool promptIncomingAccept(const QString& filename, qulonglong file_size,
                              const QString& sha256, const QString& sas_code);

private:
    void setupUi();
    void applyTheme();
    QWidget* buildHeader();
    QWidget* buildSendPage();
    QWidget* buildReceivePage();
    void appendLog(const QString& line);
    void updateLocalAddressDisplay();

    // Header & navigation
    QPushButton* tab_send_btn_ = nullptr;
    QPushButton* tab_recv_btn_ = nullptr;
    QStackedWidget* stack_ = nullptr;

    // Send UI
    FileDropZone* drop_zone_ = nullptr;
    QListWidget* peer_list_ = nullptr;
    QPushButton* refresh_peers_btn_ = nullptr;
    QLabel* discovery_status_ = nullptr;
    QLineEdit* target_ip_edit_ = nullptr;
    QSpinBox* send_port_spin_ = nullptr;
    QCheckBox* send_direct_chk_ = nullptr;
    QComboBox* send_iface_combo_ = nullptr;
    QProgressBar* send_progress_ = nullptr;
    QLabel* send_status_label_ = nullptr;
    QLabel* send_metrics_label_ = nullptr;
    QPushButton* send_btn_ = nullptr;
    QPushButton* send_cancel_btn_ = nullptr;

    // Receive UI
    QLineEdit* save_dir_edit_ = nullptr;
    QPushButton* open_dir_btn_ = nullptr;
    QLabel* local_addr_label_ = nullptr;
    QPushButton* copy_addr_btn_ = nullptr;
    QSpinBox* recv_port_spin_ = nullptr;
    QCheckBox* recv_direct_chk_ = nullptr;
    QComboBox* recv_iface_combo_ = nullptr;
    QCheckBox* auto_accept_chk_ = nullptr;
    QCheckBox* keep_partial_chk_ = nullptr;
    QProgressBar* recv_progress_ = nullptr;
    QLabel* recv_status_label_ = nullptr;
    QLabel* recv_metrics_label_ = nullptr;
    QPushButton* recv_toggle_btn_ = nullptr;

    // Log drawer
    QTextEdit* log_view_ = nullptr;
    QPushButton* toggle_log_btn_ = nullptr;

    // Auto-refresh discovery timer
    QTimer* auto_discover_timer_ = nullptr;

    // Background worker threads & state
    std::atomic<bool> send_busy_{false};
    std::atomic<bool> send_cancel_{false};
    std::thread send_thread_;

    std::atomic<bool> recv_busy_{false};
    std::atomic<bool> recv_cancel_{false};
    std::thread recv_thread_;

    std::atomic<bool> discover_busy_{false};
    std::thread discover_thread_;
};
