#include <QApplication>
#include <QFile>
#include <QIcon>
#include <QMetaType>
#include <QVariantMap>
#include <QVector>

#include "mainwindow.hpp"

int main(int argc, char* argv[]) {
    QApplication::setAttribute(Qt::AA_EnableHighDpiScaling);
    QApplication::setAttribute(Qt::AA_UseHighDpiPixmaps);

    QApplication app(argc, argv);
    app.setApplicationName("FileShare");
    app.setApplicationVersion("2.0.0");
    app.setOrganizationName("fileshare");

    qRegisterMetaType<QVector<QVariantMap>>("QVector<QVariantMap>");

    // Load icon from AppDir/system or fallback relative path
    const QStringList icon_paths = {
        QCoreApplication::applicationDirPath() + "/../share/icons/hicolor/scalable/apps/fileshare.svg",
        QCoreApplication::applicationDirPath() + "/../packaging/fileshare.svg",
        "packaging/fileshare.svg",
    };
    for (const auto& p : icon_paths) {
        if (QFile::exists(p)) {
            app.setWindowIcon(QIcon(p));
            break;
        }
    }

    MainWindow win;
    win.show();
    return app.exec();
}
