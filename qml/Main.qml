import QtQuick
import QtQuick.Controls
import QtQuick.Controls.impl
import QtQuick.Controls.Material
import QtQuick.Controls.Material.impl
import QtQuick.Dialogs
import QtQuick.Layouts

ApplicationWindow {
    id: window
    required property var backend
    readonly property var ui: backend.state
    readonly property int roleIndex: ui.role === "receive" ? 0 : (ui.role === "devices" ? 1 : (ui.role === "send" ? 2 : 3))
    readonly property string pageTitle: ({
        receive: "接收文件",
        devices: "连接设备",
        send: "发送文件",
        settings: "系统设置"
    })[ui.role] || "接收文件"

    // Material Design 3 Tonal Palette (Indigo / Slate)
    readonly property string monoFont: Qt.platform.os === "windows" ? "Consolas" : "Menlo"
    readonly property color surface: "#faf8ff"
    readonly property color surfaceLow: "#f2f0fa"
    readonly property color surfaceCard: "#ffffff"
    readonly property color surfaceHigh: "#e8e6f3"
    readonly property color ink: "#1b1b24"
    readonly property color inkMuted: "#54566b"
    readonly property color primary: "#4355b9"
    readonly property color primaryContainer: "#dee1ff"
    readonly property color primaryContainerInk: "#001258"
    readonly property color outlineVariant: "#dfdeec"
    readonly property color success: "#1b6b4f"
    readonly property color successContainer: "#d6f3e5"
    readonly property color warning: "#8a5600"
    readonly property color warningContainer: "#ffebcc"
    readonly property color errorColor: "#ba1a1a"
    readonly property color errorContainer: "#ffdad6"

    width: 1080
    height: 730
    minimumWidth: 840
    minimumHeight: 600
    visible: true
    title: pageTitle + " · CipherDrop"
    color: window.surface
    Material.theme: Material.Light
    Material.primary: window.primary
    Material.accent: window.primary

    onClosing: function(close) {
        close.accepted = ui.canClose
        if (!close.accepted)
            backend.requestClose()
    }

    Connections {
        target: window.backend
        function onCloseReady() { window.close() }
        function onStateChanged() {
            if (ui.toastSeq > toastState.lastSeq && ui.toastMessage.length > 0) {
                toastState.lastSeq = ui.toastSeq
                toastState.text = ui.toastMessage
                toastState.tone = ui.toastTone
                toastState.shown = true
                toastTimer.restart()
            }
            if (ui.settingsRevision !== settingsDraft.syncedRevision) {
                settingsDraft.syncFromSettings()
            }
        }
    }

    QtObject {
        id: toastState
        property int lastSeq: 0
        property string text: ""
        property string tone: "info"
        property bool shown: false
    }

    Timer {
        id: toastTimer
        interval: 3200
        onTriggered: toastState.shown = false
    }

    QtObject {
        id: settingsDraft
        property int syncedRevision: -1
        property string host: ""
        property string name: ""
        property string portText: "8765"
        property string pairPortText: "8766"
        property string pairTimeoutText: "120"
        property string idleTimeoutText: "600"
        property string maxReceiveText: "10"
        property bool discovery: true

        function syncFromSettings() {
            syncedRevision = ui.settingsRevision
            host = ui.settings.host
            name = ui.settings.name
            portText = String(ui.settings.port)
            pairPortText = String(ui.settings.pair_port)
            pairTimeoutText = String(ui.settings.pair_timeout)
            idleTimeoutText = String(ui.settings.idle_timeout)
            maxReceiveText = String(ui.settings.max_receive_mib)
            discovery = ui.settings.discovery
        }
        Component.onCompleted: syncFromSettings()
    }

    FileDialog {
        id: sourceDialog
        title: "选择要发送的文件"
        fileMode: FileDialog.OpenFile
        onAccepted: backend.selectFile(selectedFile)
    }

    FileDialog {
        id: receiverKeyDialog
        title: "导入接收方公钥 (.pem)"
        nameFilters: ["公钥文件 (*.pem)", "所有文件 (*)"]
        onAccepted: backend.selectReceiverKey(selectedFile)
    }

    FileDialog {
        id: exportKeyDialog
        title: "导出本机接收公钥"
        fileMode: FileDialog.SaveFile
        options: FileDialog.DontConfirmOverwrite
        defaultSuffix: "pem"
        nameFilters: ["公钥文件 (*.pem)"]
        onAccepted: backend.exportReceiverKey(selectedFile)
    }

    // ── Reusable MD3 Components (Flicker-free State Layer Architecture) ──

    component MIcon: Item {
        id: iconRoot
        property string name: ""
        property color color: window.ink
        property int size: 20
        implicitWidth: size
        implicitHeight: size
        IconImage {
            anchors.centerIn: parent
            source: iconRoot.name ? Qt.resolvedUrl("icons/" + iconRoot.name + ".svg") : ""
            sourceSize: Qt.size(iconRoot.size * 2, iconRoot.size * 2)
            width: iconRoot.size
            height: iconRoot.size
            color: iconRoot.color
            smooth: true
        }
    }

    component StatusDot: Item {
        id: dotRoot
        property color color: window.success
        property bool pulse: false
        implicitWidth: 12
        implicitHeight: 12
        Rectangle {
            visible: dotRoot.pulse
            anchors.centerIn: parent
            width: 12
            height: 12
            radius: 6
            color: dotRoot.color
            opacity: 0.35
            SequentialAnimation on scale {
                running: dotRoot.pulse
                loops: Animation.Infinite
                NumberAnimation { from: 1.0; to: 2.0; duration: 1100; easing.type: Easing.OutCubic }
                NumberAnimation { from: 2.0; to: 1.0; duration: 1100; easing.type: Easing.InCubic }
            }
            SequentialAnimation on opacity {
                running: dotRoot.pulse
                loops: Animation.Infinite
                NumberAnimation { from: 0.42; to: 0.0; duration: 1100; easing.type: Easing.OutCubic }
                NumberAnimation { from: 0.0; to: 0.42; duration: 1100; easing.type: Easing.InCubic }
            }
        }
        Rectangle {
            anchors.centerIn: parent
            width: 8
            height: 8
            radius: 4
            color: dotRoot.color
        }
    }

    component MD3Button: Button {
        id: btn
        property string variant: "filled" // filled | tonal | outlined | text | danger
        property string iconName: ""
        implicitHeight: 40
        topPadding: 0
        bottomPadding: 0
        leftPadding: iconName ? 16 : 20
        rightPadding: 20
        hoverEnabled: true

        readonly property color baseColor: {
            if (!enabled) return variant === "text" || variant === "outlined" ? "transparent" : "#ecebf3"
            if (variant === "filled") return window.primary
            if (variant === "tonal") return window.primaryContainer
            if (variant === "danger") return window.errorContainer
            return "transparent"
        }
        readonly property color stateLayerColor: {
            if (variant === "filled") return "#ffffff"
            if (variant === "danger") return window.errorColor
            return window.primary
        }
        readonly property color fgColor: {
            if (!enabled) return "#8d8fa3"
            if (variant === "filled") return "#ffffff"
            if (variant === "tonal") return window.primaryContainerInk
            if (variant === "danger") return window.errorColor
            return window.primary
        }

        // Official MD3 State Layer: animate opacity on a solid tint (never RGB through #00000000)
        background: Rectangle {
            radius: height / 2
            color: btn.baseColor
            border.width: btn.variant === "outlined" ? 1 : 0
            border.color: btn.enabled ? window.outlineVariant : "#e2e2ec"
            clip: true

            Rectangle {
                anchors.fill: parent
                radius: parent.radius
                color: btn.stateLayerColor
                opacity: !btn.enabled ? 0.0 : (btn.down ? 0.14 : (btn.hovered ? 0.08 : 0.0))
                Behavior on opacity { NumberAnimation { duration: 120; easing.type: Easing.OutQuad } }
            }

            Ripple {
                anchors.fill: parent
                clipRadius: parent.radius
                pressed: btn.pressed
                anchor: btn
                active: btn.down
                color: btn.variant === "filled" ? "#33ffffff" : "#1f4355b9"
            }
        }
        contentItem: RowLayout {
            spacing: 8
            MIcon {
                visible: btn.iconName.length > 0
                name: btn.iconName
                color: btn.fgColor
                size: 18
            }
            Text {
                text: btn.text
                color: btn.fgColor
                font.pixelSize: 14
                font.weight: Font.DemiBold
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }
    }

    component MD3Card: Rectangle {
        id: card
        default property alias content: cardBody.data
        property color surfaceColor: window.surfaceCard
        property int padding: 22
        Layout.fillWidth: true
        implicitHeight: cardBody.implicitHeight + padding * 2
        radius: 24
        color: surfaceColor
        border.width: 1
        border.color: window.outlineVariant
        ColumnLayout {
            id: cardBody
            anchors.fill: parent
            anchors.margins: card.padding
            spacing: 14
        }
    }

    component NavItem: Button {
        id: nav
        required property bool selected
        required property string iconName
        property int badgeCount: 0
        property bool activeDot: false
        Layout.fillWidth: true
        implicitHeight: 48
        topPadding: 0
        bottomPadding: 0
        leftPadding: 16
        rightPadding: 14
        hoverEnabled: true

        background: Rectangle {
            radius: 24
            color: "transparent"
            clip: true

            Rectangle {
                anchors.fill: parent
                radius: 24
                color: window.primary
                opacity: nav.down ? 0.12 : (nav.hovered ? 0.06 : 0.0)
                Behavior on opacity { NumberAnimation { duration: 120; easing.type: Easing.OutQuad } }
            }

            Ripple {
                anchors.fill: parent
                clipRadius: 24
                pressed: nav.pressed
                anchor: nav
                active: nav.down
                color: "#1f4355b9"
            }
        }
        contentItem: RowLayout {
            spacing: 12
            MIcon {
                name: nav.iconName
                color: nav.selected ? window.primaryContainerInk : window.inkMuted
                size: 20
            }
            Text {
                Layout.fillWidth: true
                text: nav.text
                color: nav.selected ? window.primaryContainerInk : window.inkMuted
                font.pixelSize: 14
                font.weight: nav.selected ? Font.DemiBold : Font.Medium
                verticalAlignment: Text.AlignVCenter
            }
            StatusDot {
                visible: nav.activeDot
                color: window.success
                pulse: false
            }
            Rectangle {
                visible: nav.badgeCount > 0
                implicitWidth: Math.max(22, badgeText.implicitWidth + 12)
                implicitHeight: 22
                radius: 11
                color: nav.selected ? window.primary : "#d9dcf7"
                Text {
                    id: badgeText
                    anchors.centerIn: parent
                    text: String(nav.badgeCount)
                    color: nav.selected ? "#ffffff" : window.primaryContainerInk
                    font.pixelSize: 11
                    font.weight: Font.Bold
                }
            }
        }
    }

    component PageHeader: RowLayout {
        id: headerRoot
        property string eyebrow: ""
        property string titleText: ""
        property string subtitleText: ""
        default property alias trailing: trailingBox.data
        Layout.fillWidth: true
        spacing: 12
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2
            Text {
                visible: headerRoot.eyebrow.length > 0
                text: headerRoot.eyebrow
                color: window.primary
                font.pixelSize: 11
                font.weight: Font.Bold
                font.letterSpacing: 1.2
            }
            Label {
                text: headerRoot.titleText
                color: window.ink
                font.pixelSize: 28
                font.weight: Font.Bold
            }
            Label {
                Layout.fillWidth: true
                text: headerRoot.subtitleText
                color: window.inkMuted
                font.pixelSize: 13
                wrapMode: Text.Wrap
            }
        }
        Item { Layout.fillWidth: true }
        RowLayout {
            id: trailingBox
            Layout.fillWidth: false
            Layout.alignment: Qt.AlignVCenter
            spacing: 8
        }
    }

    component CodeBadge: Rectangle {
        id: codeRoot
        property string code: ""
        property string caption: "六位安全配对码"
        Layout.preferredWidth: 210
        Layout.preferredHeight: 86
        radius: 20
        color: window.primaryContainer
        border.width: 1
        border.color: "#c5cbff"
        Column {
            anchors.centerIn: parent
            spacing: 3
            Text {
                anchors.horizontalCenter: parent.horizontalCenter
                text: codeRoot.caption
                color: window.primaryContainerInk
                opacity: 0.78
                font.pixelSize: 11
                font.weight: Font.Medium
            }
            Text {
                anchors.horizontalCenter: parent.horizontalCenter
                text: codeRoot.code ? (codeRoot.code.slice(0, 3) + " " + codeRoot.code.slice(3)) : "— — —"
                color: window.primary
                font.family: window.monoFont
                font.pixelSize: 30
                font.weight: Font.Bold
                font.letterSpacing: 2
            }
        }
    }

    component Chip: Rectangle {
        id: chip
        property string text: ""
        property color bg: window.surfaceHigh
        property color fg: window.inkMuted
        property bool pulse: false
        property color dotColor: fg
        property bool showDot: false
        implicitWidth: chipRow.implicitWidth + 22
        implicitHeight: 28
        radius: 14
        color: bg
        RowLayout {
            id: chipRow
            anchors.centerIn: parent
            spacing: 6
            StatusDot { visible: chip.showDot; color: chip.dotColor; pulse: chip.pulse }
            Text {
                text: chip.text
                color: chip.fg
                font.pixelSize: 12
                font.weight: Font.DemiBold
            }
        }
    }

    component FieldLabel: Label {
        color: window.inkMuted
        font.pixelSize: 12
        font.weight: Font.Medium
    }

    component SubText: Label {
        Layout.fillWidth: true
        color: window.inkMuted
        font.pixelSize: 13
        wrapMode: Text.Wrap
    }

    // ── Main Application Shell ───────────────────────────────────────────

    RowLayout {
        anchors.fill: parent
        spacing: 0

        // Left Navigation Rail
        Rectangle {
            Layout.preferredWidth: 242
            Layout.fillHeight: true
            color: window.surfaceLow

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                anchors.topMargin: 24
                spacing: 6

                // Brand Header
                RowLayout {
                    Layout.bottomMargin: 20
                    Layout.leftMargin: 6
                    spacing: 12
                    Rectangle {
                        width: 42
                        height: 42
                        radius: 14
                        gradient: Gradient {
                            GradientStop { position: 0.0; color: "#4f62cc" }
                            GradientStop { position: 1.0; color: "#3646a1" }
                        }
                        MIcon {
                            anchors.centerIn: parent
                            name: "shield_lock"
                            color: "#ffffff"
                            size: 22
                        }
                    }
                    ColumnLayout {
                        spacing: 1
                        Text {
                            text: "CipherDrop"
                            color: window.ink
                            font.pixelSize: 18
                            font.weight: Font.Bold
                            font.letterSpacing: 0.3
                        }
                        Text {
                            text: "混合加密安全传输"
                            color: window.inkMuted
                            font.pixelSize: 11
                            font.weight: Font.Medium
                        }
                    }
                }

                Item {
                    Layout.fillWidth: true
                    implicitHeight: navCol.implicitHeight

                    // Smooth gliding MD3 active navigation pill
                    Rectangle {
                        width: parent.width
                        height: 48
                        radius: 24
                        color: window.primaryContainer
                        y: window.roleIndex * 54
                        Behavior on y {
                            NumberAnimation { duration: 220; easing.type: Easing.OutCubic }
                        }
                    }

                    ColumnLayout {
                        id: navCol
                        anchors.left: parent.left
                        anchors.right: parent.right
                        spacing: 6

                        NavItem {
                            text: "接收文件"
                            iconName: "download"
                            selected: ui.role === "receive"
                            badgeCount: ui.canApprove ? 1 : 0
                            onClicked: backend.setRole("receive")
                        }
                        NavItem {
                            text: "连接设备"
                            iconName: "devices"
                            selected: ui.role === "devices"
                            badgeCount: ui.discoveries.length
                            onClicked: backend.setRole("devices")
                        }
                        NavItem {
                            text: "发送文件"
                            iconName: "upload"
                            selected: ui.role === "send"
                            activeDot: ui.senderConnected
                            onClicked: backend.setRole("send")
                        }
                        NavItem {
                            text: "系统设置"
                            iconName: "settings"
                            selected: ui.role === "settings"
                            onClicked: backend.setRole("settings")
                        }
                    }
                }

                Item { Layout.fillHeight: true }

                // Persistent Global Receiver & Multicast Status Card
                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: railCardCol.implicitHeight + 28
                    radius: 20
                    color: window.surfaceCard
                    border.width: 1
                    border.color: window.outlineVariant

                    ColumnLayout {
                        id: railCardCol
                        anchors.fill: parent
                        anchors.margins: 14
                        spacing: 8

                        RowLayout {
                            Layout.fillWidth: true
                            StatusDot {
                                color: ui.receiverRunning ? window.success : "#989ab0"
                                pulse: ui.receiverRunning
                            }
                            Text {
                                Layout.fillWidth: true
                                text: ui.receiverRunning ? (ui.pairWindow ? "开放配对中" : (ui.discoveryActive ? "组播在线" : "接收在线")) : "接收已关闭"
                                color: ui.receiverRunning ? window.success : window.inkMuted
                                font.pixelSize: 13
                                font.weight: Font.DemiBold
                            }
                            Switch {
                                checked: ui.receiverRunning
                                enabled: !ui.receiverBusy && !ui.closing
                                scale: 0.82
                                onToggled: backend.toggleReceiver()
                            }
                        }

                        Text {
                            text: ui.settings.host
                            color: window.ink
                            font.family: window.monoFont
                            font.pixelSize: 14
                            font.weight: Font.DemiBold
                        }
                        Text {
                            text: "文件 " + ui.settings.port + "  ·  配对 " + ui.settings.pair_port
                            color: window.inkMuted
                            font.pixelSize: 11
                        }
                    }
                }
            }
        }

        // Right Content Area
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true

            StackLayout {
                id: pageStack
                anchors.fill: parent
                currentIndex: window.roleIndex

                onCurrentIndexChanged: pageEnterAnim.restart()

                // ════════════ PAGE 0: RECEIVE ════════════
                ScrollView {
                    clip: true
                    contentWidth: availableWidth
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                    ColumnLayout {
                        width: parent.width - 56
                        x: 28
                        y: 26
                        spacing: 16

                        PageHeader {
                            eyebrow: "RECEIVER HUB"
                            titleText: "接收文件"
                            subtitleText: "开启后持续通过局域网组播通告在线状态，验签解密并按原名落盘"
                            Chip {
                                showDot: true
                                pulse: ui.receiverRunning
                                dotColor: ui.pairWindow ? window.primary : (ui.receiverRunning ? window.success : "#8d8fa3")
                                bg: ui.pairWindow ? window.primaryContainer : (ui.receiverRunning ? window.successContainer : window.surfaceHigh)
                                fg: ui.pairWindow ? window.primaryContainerInk : (ui.receiverRunning ? window.success : window.inkMuted)
                                text: ui.closing ? "正在关闭" : (ui.pairWindow ? "等待发送端配对" : (ui.receiverRunning ? "接收在线" : "已停止"))
                            }
                        }

                        MD3Card {
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 16
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 8
                                    Label {
                                        text: "安全配对与接收会话"
                                        color: window.ink
                                        font.pixelSize: 16
                                        font.weight: Font.DemiBold
                                    }
                                    SubText { text: ui.receiverStatus }
                                    RowLayout {
                                        spacing: 8
                                        Chip { text: "上限 " + ui.settings.max_receive_mib + " MiB" }
                                        Chip { text: "配对 " + ui.settings.pair_timeout + " 秒" }
                                        Chip { text: "空闲 " + ui.settings.idle_timeout + " 秒" }
                                    }
                                }
                                CodeBadge {
                                    visible: ui.receiverCode.length > 0
                                    code: ui.receiverCode
                                    caption: "接收端配对码"
                                }
                            }

                            ProgressBar {
                                Layout.fillWidth: true
                                visible: ui.receiverBusy && !ui.canApprove
                                indeterminate: true
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10
                                MD3Button {
                                    objectName: "receiveStartButton"
                                    text: "开放配对窗口"
                                    iconName: "link"
                                    variant: "filled"
                                    visible: ui.receiverRunning && !ui.receiverBusy
                                    enabled: !ui.closing
                                    onClicked: backend.startPairing()
                                }
                                MD3Button {
                                    objectName: "startReceivingButton"
                                    text: "开启接收服务"
                                    iconName: "power"
                                    variant: "filled"
                                    visible: !ui.receiverRunning && !ui.receiverBusy
                                    enabled: !ui.closing
                                    onClicked: backend.startReceiver()
                                }
                                MD3Button {
                                    objectName: "confirmPairButton"
                                    text: "六码一致，允许配对"
                                    iconName: "check_circle"
                                    variant: "filled"
                                    visible: ui.canApprove
                                    enabled: !ui.closing
                                    onClicked: backend.approvePairing()
                                }
                                MD3Button {
                                    objectName: "cancelReceiveButton"
                                    text: "取消配对"
                                    iconName: "close"
                                    variant: "outlined"
                                    visible: ui.receiverPairing
                                    enabled: !ui.closing
                                    onClicked: backend.cancelReceiverPairing()
                                }
                                MD3Button {
                                    objectName: "stopReceivingButton"
                                    text: "停止接收"
                                    iconName: "power"
                                    variant: "outlined"
                                    visible: ui.receiverRunning && !ui.receiverBusy
                                    enabled: !ui.closing
                                    onClicked: backend.stopReceiver()
                                }
                                Item { Layout.fillWidth: true }
                            }
                        }

                        MD3Card {
                            RowLayout {
                                Layout.fillWidth: true
                                Label {
                                    text: "最近收件"
                                    color: window.ink
                                    font.pixelSize: 16
                                    font.weight: Font.DemiBold
                                }
                                Item { Layout.fillWidth: true }
                                MD3Button {
                                    text: "打开收件目录"
                                    iconName: "folder_open"
                                    variant: "tonal"
                                    enabled: !ui.closing
                                    onClicked: backend.openReceiverFolder()
                                }
                            }

                            Rectangle {
                                visible: ui.inbox.length === 0
                                Layout.fillWidth: true
                                implicitHeight: 84
                                radius: 16
                                color: window.surfaceLow
                                Column {
                                    anchors.centerIn: parent
                                    spacing: 6
                                    MIcon {
                                        anchors.horizontalCenter: parent.horizontalCenter
                                        name: "download"
                                        color: "#9a9cb5"
                                        size: 24
                                    }
                                    Text {
                                        text: "暂无收件记录，完成配对后收到的文件将显示在这里"
                                        color: window.inkMuted
                                        font.pixelSize: 12
                                    }
                                }
                            }

                            Repeater {
                                model: ui.inbox
                                delegate: Rectangle {
                                    required property var modelData
                                    Layout.fillWidth: true
                                    implicitHeight: 54
                                    radius: 14
                                    color: window.surfaceLow
                                    RowLayout {
                                        anchors.fill: parent
                                        anchors.leftMargin: 12
                                        anchors.rightMargin: 12
                                        spacing: 12
                                        Rectangle {
                                            width: 34
                                            height: 34
                                            radius: 10
                                            color: window.primaryContainer
                                            MIcon { anchors.centerIn: parent; name: "file"; color: window.primary; size: 18 }
                                        }
                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            spacing: 1
                                            Text {
                                                Layout.fillWidth: true
                                                text: modelData.name
                                                color: window.ink
                                                font.pixelSize: 14
                                                font.weight: Font.Medium
                                                elide: Text.ElideRight
                                            }
                                            Text {
                                                text: (modelData.size ? modelData.size + "  ·  " : "") + modelData.id.slice(0, 12) + "…"
                                                color: window.inkMuted
                                                font.family: window.monoFont
                                                font.pixelSize: 11
                                            }
                                        }
                                        Text {
                                            text: modelData.time
                                            color: window.inkMuted
                                            font.pixelSize: 12
                                        }
                                        ToolButton {
                                            implicitWidth: 32
                                            implicitHeight: 32
                                            ToolTip.visible: hovered
                                            ToolTip.text: "复制传输编号"
                                            onClicked: backend.copyText(modelData.id, "传输编号")
                                            contentItem: MIcon {
                                                anchors.centerIn: parent
                                                name: "copy"
                                                color: window.inkMuted
                                                size: 16
                                            }
                                        }
                                    }
                                }
                            }

                            Label {
                                Layout.fillWidth: true
                                text: "保存路径：" + ui.receivedDir
                                color: window.inkMuted
                                font.pixelSize: 11
                                elide: Text.ElideMiddle
                            }
                        }

                        MD3Card {
                            visible: ui.receiverFingerprint.length > 0
                            surfaceColor: window.surfaceLow
                            padding: 18
                            RowLayout {
                                Layout.fillWidth: true
                                MIcon { name: "key"; color: window.primary; size: 20 }
                                Label {
                                    text: "本机接收公钥指纹 (SHA-256)"
                                    color: window.ink
                                    font.pixelSize: 14
                                    font.weight: Font.DemiBold
                                }
                                Item { Layout.fillWidth: true }
                                MD3Button {
                                    text: "复制指纹"
                                    iconName: "copy"
                                    variant: "text"
                                    onClicked: backend.copyText(ui.receiverFingerprint, "公钥指纹")
                                }
                                MD3Button {
                                    text: "导出 .pem"
                                    iconName: "key"
                                    variant: "outlined"
                                    onClicked: exportKeyDialog.open()
                                }
                            }
                            TextEdit {
                                Layout.fillWidth: true
                                readOnly: true
                                selectByMouse: true
                                wrapMode: TextEdit.WrapAnywhere
                                text: ui.receiverFingerprint
                                color: window.inkMuted
                                font.family: window.monoFont
                                font.pixelSize: 11
                            }
                        }

                        Item { Layout.preferredHeight: 20 }
                    }
                }

                // ════════════ PAGE 1: DEVICES & PAIRING ════════════
                ScrollView {
                    clip: true
                    contentWidth: availableWidth
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                    ColumnLayout {
                        width: parent.width - 56
                        x: 28
                        y: 26
                        spacing: 16

                        PageHeader {
                            eyebrow: "PEER DISCOVERY & PAIRING"
                            titleText: "连接设备"
                            subtitleText: "通过 RFC 2365 组播发现附近接收端，或手动指定地址完成 X25519 六位码配对"
                            Chip {
                                visible: ui.targetSelected
                                showDot: true
                                pulse: ui.senderConnected || ui.senderPairing
                                dotColor: ui.senderConnected ? window.success : window.primary
                                bg: ui.senderConnected ? window.successContainer : window.primaryContainer
                                fg: ui.senderConnected ? window.success : window.primaryContainerInk
                                text: ui.senderConnected ? "加密会话已建立" : (ui.senderPairing ? "正在配对" : "已选定设备")
                            }
                        }

                        // Nearby Multicast Devices Card (shown when not locked to a target)
                        MD3Card {
                            visible: !ui.targetSelected
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10
                                Label {
                                    text: "附近在线设备"
                                    color: window.ink
                                    font.pixelSize: 16
                                    font.weight: Font.DemiBold
                                }
                                StatusDot {
                                    visible: ui.discoveryActive
                                    color: window.primary
                                    pulse: ui.discoveryActive
                                }
                                Item { Layout.fillWidth: true }
                                MD3Button {
                                    text: "刷新"
                                    iconName: "refresh"
                                    variant: "text"
                                    enabled: !ui.closing
                                    onClicked: backend.refreshDiscovery()
                                }
                                MD3Button {
                                    objectName: "useLocalReceiverButton"
                                    text: "本机测试"
                                    iconName: "devices"
                                    variant: "tonal"
                                    visible: ui.receiverRunning
                                    enabled: !ui.closing
                                    onClicked: backend.selectDevice(ui.settings.host, ui.settings.port, ui.settings.pair_port)
                                }
                                MD3Button {
                                    text: manualBox.visible ? "收起手动输入" : "手动输入 IP"
                                    variant: "outlined"
                                    onClicked: manualBox.visible = !manualBox.visible
                                }
                            }

                            Rectangle {
                                visible: ui.discoveries.length === 0
                                Layout.fillWidth: true
                                implicitHeight: 88
                                radius: 16
                                color: window.surfaceLow
                                Column {
                                    anchors.centerIn: parent
                                    spacing: 6
                                    MIcon {
                                        anchors.horizontalCenter: parent.horizontalCenter
                                        name: "radar"
                                        color: window.primary
                                        size: 24
                                    }
                                    Text {
                                        text: ui.discoveryStatus
                                        color: window.inkMuted
                                        font.pixelSize: 12
                                    }
                                }
                            }

                            Repeater {
                                model: ui.discoveries
                                delegate: Rectangle {
                                    required property var modelData
                                    Layout.fillWidth: true
                                    implicitHeight: 68
                                    radius: 18
                                    color: window.surfaceLow
                                    border.width: modelData.pairing ? 1 : 0
                                    border.color: "#b7e2ce"
                                    RowLayout {
                                        anchors.fill: parent
                                        anchors.leftMargin: 14
                                        anchors.rightMargin: 14
                                        spacing: 12
                                        Rectangle {
                                            width: 40
                                            height: 40
                                            radius: 14
                                            color: modelData.pairing ? window.successContainer : window.primaryContainer
                                            MIcon {
                                                anchors.centerIn: parent
                                                name: "devices"
                                                color: modelData.pairing ? window.success : window.primary
                                                size: 20
                                            }
                                        }
                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            spacing: 3
                                            Text {
                                                text: modelData.name
                                                color: window.ink
                                                font.pixelSize: 14
                                                font.weight: Font.DemiBold
                                                elide: Text.ElideRight
                                                Layout.fillWidth: true
                                            }
                                            RowLayout {
                                                spacing: 8
                                                Text {
                                                    text: modelData.host + ":" + modelData.port
                                                    color: window.inkMuted
                                                    font.family: window.monoFont
                                                    font.pixelSize: 12
                                                }
                                                Chip {
                                                    implicitHeight: 22
                                                    showDot: true
                                                    pulse: modelData.pairing
                                                    dotColor: modelData.pairing ? window.success : "#8d8fa3"
                                                    bg: modelData.pairing ? window.successContainer : window.surfaceHigh
                                                    fg: modelData.pairing ? window.success : window.inkMuted
                                                    text: modelData.pairing ? "可立即配对" : "在线 · 待开放配对"
                                                }
                                            }
                                        }
                                        MD3Button {
                                            objectName: "device-" + modelData.port
                                            text: "选择"
                                            variant: modelData.pairing ? "filled" : "tonal"
                                            enabled: !ui.senderBusy && !ui.senderConnected && !ui.closing
                                            onClicked: backend.selectDevice(modelData.host, modelData.port, modelData.pairPort)
                                        }
                                    }
                                }
                            }

                            // Collapsible Manual IP Box
                            Rectangle {
                                id: manualBox
                                visible: false
                                Layout.fillWidth: true
                                implicitHeight: manualCol.implicitHeight + 28
                                radius: 18
                                color: window.surfaceLow
                                border.width: 1
                                border.color: window.outlineVariant
                                ColumnLayout {
                                    id: manualCol
                                    anchors.fill: parent
                                    anchors.margins: 14
                                    spacing: 12
                                    Label {
                                        text: "手动指定接收端地址"
                                        color: window.ink
                                        font.pixelSize: 14
                                        font.weight: Font.DemiBold
                                    }
                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: 12
                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            Layout.preferredWidth: 2
                                            spacing: 4
                                            FieldLabel { text: "接收方 IPv4 地址" }
                                            TextField {
                                                id: targetAddress
                                                Layout.fillWidth: true
                                                placeholderText: "例如 192.168.10.20"
                                                text: ui.targetHost
                                            }
                                        }
                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            Layout.preferredWidth: 1
                                            spacing: 4
                                            FieldLabel { text: "文件端口" }
                                            TextField {
                                                id: targetPort
                                                Layout.fillWidth: true
                                                text: String(ui.targetPort)
                                                validator: IntValidator { bottom: 1; top: 65535 }
                                            }
                                        }
                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            Layout.preferredWidth: 1
                                            spacing: 4
                                            FieldLabel { text: "配对端口" }
                                            TextField {
                                                id: targetPairPort
                                                Layout.fillWidth: true
                                                text: String(ui.targetPairPort)
                                                validator: IntValidator { bottom: 1; top: 65535 }
                                            }
                                        }
                                    }
                                    RowLayout {
                                        MD3Button {
                                            objectName: "useManualTargetButton"
                                            text: "选定此设备"
                                            variant: "filled"
                                            enabled: !ui.senderBusy && !ui.senderConnected && !ui.closing
                                            onClicked: backend.selectDevice(
                                                targetAddress.text,
                                                parseInt(targetPort.text) || 0,
                                                parseInt(targetPairPort.text) || 0
                                            )
                                        }
                                        Label {
                                            visible: ui.targetError.length > 0
                                            text: ui.targetError
                                            color: window.errorColor
                                            font.pixelSize: 12
                                        }
                                    }
                                }
                            }
                        }

                        // Selected Target Pairing Card
                        MD3Card {
                            visible: ui.targetSelected

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 14
                                Rectangle {
                                    width: 44
                                    height: 44
                                    radius: 14
                                    color: ui.senderConnected ? window.successContainer : window.primaryContainer
                                    MIcon {
                                        anchors.centerIn: parent
                                        name: ui.senderConnected ? "check_circle" : "devices"
                                        color: ui.senderConnected ? window.success : window.primary
                                        size: 22
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 2
                                    RowLayout {
                                        spacing: 8
                                        Label {
                                            text: ui.targetName
                                            color: window.ink
                                            font.pixelSize: 16
                                            font.weight: Font.DemiBold
                                        }
                                        Chip {
                                            visible: !ui.senderConnected && ui.targetPairingReady
                                            implicitHeight: 22
                                            showDot: true
                                            pulse: true
                                            dotColor: window.success
                                            bg: window.successContainer
                                            fg: window.success
                                            text: "已开放配对"
                                        }
                                    }
                                    Label {
                                        text: ui.targetHost + ":" + ui.targetPort + "  (配对端口 " + ui.targetPairPort + ")"
                                        color: window.inkMuted
                                        font.family: window.monoFont
                                        font.pixelSize: 12
                                    }
                                }
                                CodeBadge {
                                    visible: ui.senderCode.length > 0
                                    code: ui.senderCode
                                    caption: "发送端配对码"
                                }
                            }

                            SubText { text: ui.senderStatus }

                            Rectangle {
                                visible: ui.targetFingerprint.length > 0
                                Layout.fillWidth: true
                                implicitHeight: fpRow.implicitHeight + 18
                                radius: 14
                                color: window.surfaceLow
                                RowLayout {
                                    id: fpRow
                                    anchors.fill: parent
                                    anchors.margins: 9
                                    spacing: 8
                                    MIcon { name: "key"; color: window.primary; size: 16 }
                                    Text {
                                        Layout.fillWidth: true
                                        text: (ui.hasPinnedKey ? "已固定公钥指纹：" : "对端公钥指纹：") + ui.targetFingerprint
                                        color: window.inkMuted
                                        font.family: window.monoFont
                                        font.pixelSize: 11
                                        elide: Text.ElideMiddle
                                    }
                                    MD3Button {
                                        visible: ui.hasPinnedKey && !ui.targetLocal && !ui.senderConnected && !ui.senderPairing
                                        text: "清除"
                                        variant: "text"
                                        implicitHeight: 28
                                        onClicked: backend.clearPinnedKey()
                                    }
                                }
                            }

                            ProgressBar {
                                Layout.fillWidth: true
                                visible: ui.senderBusy && !ui.senderCanApprove
                                indeterminate: true
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10

                                MD3Button {
                                    objectName: "sendPairButton"
                                    text: ui.hasPinnedKey ? "发起配对（已校对公钥）" : "发起六位码配对"
                                    iconName: "link"
                                    variant: "filled"
                                    visible: !ui.senderConnected && !ui.senderPairing
                                    enabled: !ui.senderBusy && !ui.closing
                                    onClicked: backend.connectSender()
                                }
                                MD3Button {
                                    objectName: "senderApproveButton"
                                    text: "六码一致，确认配对"
                                    iconName: "check_circle"
                                    variant: "filled"
                                    visible: ui.senderCanApprove
                                    enabled: !ui.closing
                                    onClicked: backend.approveSenderPairing()
                                }
                                MD3Button {
                                    text: "取消配对"
                                    iconName: "close"
                                    variant: "outlined"
                                    visible: ui.senderPairing
                                    enabled: !ui.closing
                                    onClicked: backend.cancelSenderPairing()
                                }
                                MD3Button {
                                    text: "前往发送文件"
                                    iconName: "upload"
                                    variant: "filled"
                                    visible: ui.senderConnected
                                    onClicked: backend.setRole("send")
                                }

                                Item { Layout.fillWidth: true }

                                MD3Button {
                                    objectName: "importKeyButton"
                                    text: ui.hasPinnedKey ? "更换公钥 .pem" : "高级：导入公钥 .pem"
                                    iconName: "key"
                                    variant: "text"
                                    visible: !ui.senderConnected && !ui.senderPairing && !ui.targetLocal
                                    enabled: !ui.senderBusy && !ui.closing
                                    onClicked: receiverKeyDialog.open()
                                }
                                MD3Button {
                                    objectName: "chooseTargetButton"
                                    text: "更换设备"
                                    variant: "outlined"
                                    visible: !ui.senderConnected && !ui.senderPairing
                                    enabled: !ui.senderBusy && !ui.closing
                                    onClicked: backend.clearTarget()
                                }
                                MD3Button {
                                    objectName: "disconnectButton"
                                    text: "断开会话"
                                    iconName: "close"
                                    variant: "outlined"
                                    visible: ui.senderConnected
                                    enabled: !ui.senderBusy && !ui.closing
                                    onClicked: backend.disconnectSender()
                                }
                            }
                        }

                        Item { Layout.preferredHeight: 20 }
                    }
                }

                // ════════════ PAGE 2: SEND FILE (Focused Transfer Workspace) ════════════
                ScrollView {
                    clip: true
                    contentWidth: availableWidth
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                    ColumnLayout {
                        width: parent.width - 56
                        x: 28
                        y: 26
                        spacing: 16

                        PageHeader {
                            eyebrow: "ENCRYPTED TRANSFER"
                            titleText: "发送文件"
                            subtitleText: "文件经加密与 RSA-PSS 签名后发送至已认证接收端"
                            Chip {
                                showDot: true
                                pulse: ui.senderConnected
                                dotColor: ui.senderConnected ? window.success : "#8d8fa3"
                                bg: ui.senderConnected ? window.successContainer : window.surfaceHigh
                                fg: ui.senderConnected ? window.success : window.inkMuted
                                text: ui.senderConnected ? ("已连接：" + ui.targetName) : "未连接设备"
                            }
                        }

                        // Connection Banner (Compact connected bar OR guide to connect)
                        MD3Card {
                            surfaceColor: ui.senderConnected ? window.surfaceCard : window.surfaceLow
                            padding: 18
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 14
                                Rectangle {
                                    width: 42
                                    height: 42
                                    radius: 14
                                    color: ui.senderConnected ? window.successContainer : window.primaryContainer
                                    MIcon {
                                        anchors.centerIn: parent
                                        name: ui.senderConnected ? "shield_lock" : "link"
                                        color: ui.senderConnected ? window.success : window.primary
                                        size: 20
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 2
                                    Text {
                                        text: ui.senderConnected
                                              ? ("目标接收端：" + ui.targetName)
                                              : "尚未建立加密会话"
                                        color: window.ink
                                        font.pixelSize: 15
                                        font.weight: Font.DemiBold
                                    }
                                    Text {
                                        text: ui.senderConnected
                                              ? (ui.targetHost + ":" + ui.targetPort + "  ·  " +
                                                 (ui.fileCipher === "chacha20-poly1305" ? "ChaCha20-Poly1305" : "AES-256-GCM") +
                                                 " + RSA-OAEP + RSA-PSS")
                                              : "先在「连接设备」页选择接收端并完成六位码配对，即可开始加密发送"
                                        color: window.inkMuted
                                        font.pixelSize: 12
                                    }
                                }
                                MD3Button {
                                    text: ui.senderConnected ? "会话详情" : "前往连接设备"
                                    iconName: "devices"
                                    variant: ui.senderConnected ? "tonal" : "filled"
                                    onClicked: backend.setRole("devices")
                                }
                                MD3Button {
                                    visible: ui.senderConnected
                                    text: "断开"
                                    variant: "outlined"
                                    enabled: !ui.senderBusy && !ui.closing
                                    onClicked: backend.disconnectSender()
                                }
                            }
                        }

                        // File Dropzone & Send Card
                        MD3Card {
                            RowLayout {
                                Layout.fillWidth: true
                                Label {
                                    text: "待发送文件"
                                    color: window.ink
                                    font.pixelSize: 16
                                    font.weight: Font.DemiBold
                                }
                                Item { Layout.fillWidth: true }
                                Chip { text: "分块流式 AEAD · 最高 1 GiB" }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: ui.fileName.length > 0 ? 78 : 148
                                radius: 18
                                color: dropArea.containsDrag ? window.primaryContainer : window.surfaceLow
                                border.width: dropArea.containsDrag ? 2 : 1
                                border.color: dropArea.containsDrag ? window.primary : window.outlineVariant
                                Behavior on implicitHeight { NumberAnimation { duration: 180; easing.type: Easing.OutCubic } }

                                DropArea {
                                    id: dropArea
                                    anchors.fill: parent
                                    onDropped: function(drop) {
                                        if (drop.hasUrls && drop.urls.length > 0) {
                                            backend.selectFile(drop.urls[0])
                                        }
                                    }
                                }

                                Column {
                                    visible: ui.fileName.length === 0
                                    anchors.centerIn: parent
                                    spacing: 10
                                    MIcon {
                                        anchors.horizontalCenter: parent.horizontalCenter
                                        name: "upload"
                                        color: window.primary
                                        size: 32
                                    }
                                    Text {
                                        anchors.horizontalCenter: parent.horizontalCenter
                                        text: "将任意文件拖放到此处，或点击下方按钮浏览"
                                        color: window.inkMuted
                                        font.pixelSize: 13
                                    }
                                    MD3Button {
                                        anchors.horizontalCenter: parent.horizontalCenter
                                        text: "选择文件"
                                        iconName: "folder_open"
                                        variant: "tonal"
                                        implicitHeight: 36
                                        enabled: !ui.senderBusy && !ui.closing
                                        onClicked: sourceDialog.open()
                                    }
                                }

                                RowLayout {
                                    visible: ui.fileName.length > 0
                                    anchors.fill: parent
                                    anchors.leftMargin: 16
                                    anchors.rightMargin: 14
                                    spacing: 12
                                    Rectangle {
                                        width: 44
                                        height: 44
                                        radius: 12
                                        color: window.primaryContainer
                                        MIcon { anchors.centerIn: parent; name: "file"; color: window.primary; size: 22 }
                                    }
                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 2
                                        Text {
                                            Layout.fillWidth: true
                                            text: ui.fileName
                                            color: window.ink
                                            font.pixelSize: 15
                                            font.weight: Font.DemiBold
                                            elide: Text.ElideMiddle
                                        }
                                        Text {
                                            text: ui.fileSize + "  ·  " + ui.filePath
                                            color: window.inkMuted
                                            font.pixelSize: 11
                                            elide: Text.ElideMiddle
                                            Layout.fillWidth: true
                                        }
                                    }
                                    MD3Button {
                                        text: "重选"
                                        variant: "text"
                                        enabled: !ui.senderBusy && !ui.closing
                                        onClicked: sourceDialog.open()
                                    }
                                    ToolButton {
                                        implicitWidth: 34
                                        implicitHeight: 34
                                        enabled: !ui.senderBusy && !ui.closing
                                        onClicked: backend.clearFile()
                                        contentItem: MIcon { anchors.centerIn: parent; name: "close"; color: window.inkMuted; size: 18 }
                                    }
                                }
                            }

                            // Smooth Sliding MD3 Segmented Switch for AEAD File Cipher
                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: cipherRow.implicitHeight + 20
                                radius: 16
                                color: window.surfaceLow
                                RowLayout {
                                    id: cipherRow
                                    anchors.fill: parent
                                    anchors.leftMargin: 16
                                    anchors.rightMargin: 14
                                    anchors.topMargin: 10
                                    anchors.bottomMargin: 10
                                    spacing: 16

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 2
                                        RowLayout {
                                            spacing: 6
                                            MIcon { name: "shield_lock"; color: window.primary; size: 16 }
                                            Text {
                                                text: "对称加密套件 (AEAD)"
                                                color: window.ink
                                                font.pixelSize: 13
                                                font.weight: Font.DemiBold
                                            }
                                        }
                                        Text {
                                            Layout.fillWidth: true
                                            text: ui.fileCipher === "chacha20-poly1305"
                                                  ? "RFC 8439 流加密 AEAD · 无硬件加速环境性能稳定"
                                                  : "NIST 标准 AEAD · 支持硬件 AES-NI 高速加解密"
                                            color: window.inkMuted
                                            font.pixelSize: 11
                                            elide: Text.ElideRight
                                        }
                                    }

                                    Rectangle {
                                        id: cipherSwitch
                                        objectName: "fileCipherChoice"
                                        readonly property int segCount: Math.max(1, ui.fileCiphers.length)
                                        readonly property int activeIndex: Math.max(0, ui.fileCiphers.findIndex(e => e.id === ui.fileCipher))
                                        readonly property int segWidth: 158
                                        Layout.fillWidth: false
                                        implicitWidth: segWidth * segCount + 8
                                        implicitHeight: 40
                                        radius: 20
                                        color: "#e6e5f2"

                                        // Gliding active pill thumb
                                        Rectangle {
                                            x: 4 + cipherSwitch.activeIndex * cipherSwitch.segWidth
                                            y: 4
                                            width: cipherSwitch.segWidth
                                            height: parent.height - 8
                                            radius: 16
                                            color: window.surfaceCard
                                            border.width: 1
                                            border.color: "#d4d8f2"
                                            Behavior on x {
                                                NumberAnimation { duration: 220; easing.type: Easing.OutCubic }
                                            }
                                        }

                                        Row {
                                            anchors.fill: parent
                                            anchors.margins: 4

                                            Repeater {
                                                model: ui.fileCiphers
                                                delegate: Item {
                                                    id: segSlot
                                                    required property var modelData
                                                    readonly property bool active: modelData.id === ui.fileCipher
                                                    objectName: "cipher-" + modelData.id
                                                    width: cipherSwitch.segWidth
                                                    height: parent.height

                                                    Rectangle {
                                                        anchors.fill: parent
                                                        radius: 16
                                                        color: window.primary
                                                        opacity: !segMouse.enabled ? 0.0 : (segMouse.pressed ? 0.10 : (segMouse.containsMouse && !segSlot.active ? 0.05 : 0.0))
                                                        Behavior on opacity { NumberAnimation { duration: 120 } }
                                                    }

                                                    Row {
                                                        anchors.centerIn: parent
                                                        spacing: 6
                                                        Rectangle {
                                                            width: 7
                                                            height: 7
                                                            radius: 3.5
                                                            anchors.verticalCenter: parent.verticalCenter
                                                            color: window.primary
                                                            opacity: segSlot.active ? 1.0 : 0.0
                                                            scale: segSlot.active ? 1.0 : 0.4
                                                            Behavior on opacity { NumberAnimation { duration: 180 } }
                                                            Behavior on scale { NumberAnimation { duration: 200; easing.type: Easing.OutCubic } }
                                                        }
                                                        Text {
                                                            text: segSlot.modelData.label
                                                            color: segSlot.active ? window.primary : window.inkMuted
                                                            font.pixelSize: 12
                                                            font.weight: segSlot.active ? Font.DemiBold : Font.Medium
                                                            anchors.verticalCenter: parent.verticalCenter
                                                            Behavior on color { ColorAnimation { duration: 160 } }
                                                        }
                                                    }

                                                    MouseArea {
                                                        id: segMouse
                                                        anchors.fill: parent
                                                        hoverEnabled: true
                                                        cursorShape: Qt.PointingHandCursor
                                                        enabled: !ui.senderBusy && !ui.closing
                                                        onClicked: backend.setFileCipher(segSlot.modelData.id)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            ColumnLayout {
                                Layout.fillWidth: true
                                visible: ui.senderBusy
                                spacing: 4
                                ProgressBar {
                                    Layout.fillWidth: true
                                    indeterminate: ui.sendProgress <= 0
                                    from: 0.0
                                    to: 1.0
                                    value: ui.sendProgress
                                }
                                Text {
                                    visible: ui.sendProgressText.length > 0
                                    text: ui.sendProgressText
                                    color: window.inkMuted
                                    font.family: window.monoFont
                                    font.pixelSize: 11
                                }
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10
                                MD3Button {
                                    objectName: "submitButton"
                                    text: "加密并发送文件"
                                    iconName: "upload"
                                    variant: "filled"
                                    enabled: ui.senderConnected && ui.fileName.length > 0 && !ui.senderBusy && !ui.closing
                                    onClicked: backend.sendSelected()
                                }
                                MD3Button {
                                    objectName: "retryButton"
                                    text: "重试上次请求"
                                    iconName: "refresh"
                                    variant: "danger"
                                    visible: ui.senderConnected && ui.lastSendFailed && ui.canRetry
                                    enabled: !ui.senderBusy && !ui.closing
                                    onClicked: backend.retryLast()
                                }
                                SubText {
                                    visible: ui.senderConnected
                                    text: ui.senderStatus
                                }
                            }

                            Rectangle {
                                visible: ui.transferId.length > 0
                                Layout.fillWidth: true
                                implicitHeight: receiptRow.implicitHeight + 22
                                radius: 16
                                color: window.successContainer
                                RowLayout {
                                    id: receiptRow
                                    anchors.fill: parent
                                    anchors.margins: 11
                                    spacing: 10
                                    MIcon { name: "check_circle"; color: window.success; size: 22 }
                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 1
                                        Text {
                                            text: "传输完成 · 已通过完整性校验与防重放登记"
                                            color: window.success
                                            font.pixelSize: 13
                                            font.weight: Font.DemiBold
                                        }
                                        Text {
                                            text: "传输编号：" + ui.transferId
                                            color: window.success
                                            font.family: window.monoFont
                                            font.pixelSize: 11
                                        }
                                    }
                                    MD3Button {
                                        text: "复制编号"
                                        iconName: "copy"
                                        variant: "text"
                                        onClicked: backend.copyText(ui.transferId, "传输编号")
                                    }
                                }
                            }
                        }

                        Item { Layout.preferredHeight: 20 }
                    }
                }

                // ════════════ PAGE 3: SETTINGS ════════════
                ScrollView {
                    clip: true
                    contentWidth: availableWidth
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                    ColumnLayout {
                        width: parent.width - 56
                        x: 28
                        y: 26
                        spacing: 16

                        PageHeader {
                            eyebrow: "SYSTEM PREFERENCES"
                            titleText: "系统设置"
                            subtitleText: "配置监听网卡、端口、RFC 2365 组播发现及安全会话超时策略"
                        }

                        MD3Card {
                            Label {
                                text: "本地网络与设备发现"
                                color: window.ink
                                font.pixelSize: 16
                                font.weight: Font.DemiBold
                            }
                            GridLayout {
                                Layout.fillWidth: true
                                columns: 2
                                columnSpacing: 18
                                rowSpacing: 14

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "本机监听地址" }
                                    ComboBox {
                                        Layout.fillWidth: true
                                        model: ui.addresses
                                        textRole: "label"
                                        valueRole: "address"
                                        currentIndex: Math.max(0, ui.addresses.findIndex(e => e.address === settingsDraft.host))
                                        onActivated: settingsDraft.host = currentValue
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "设备通告名称（1–40 字）" }
                                    TextField {
                                        Layout.fillWidth: true
                                        text: settingsDraft.name
                                        maximumLength: 40
                                        onTextEdited: settingsDraft.name = text
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "文件传输端口 (1–65535)" }
                                    TextField {
                                        Layout.fillWidth: true
                                        text: settingsDraft.portText
                                        validator: IntValidator { bottom: 1; top: 65535 }
                                        onTextEdited: settingsDraft.portText = text
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "安全配对端口 (1–65535)" }
                                    TextField {
                                        Layout.fillWidth: true
                                        text: settingsDraft.pairPortText
                                        validator: IntValidator { bottom: 1; top: 65535 }
                                        onTextEdited: settingsDraft.pairPortText = text
                                    }
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: discRow.implicitHeight + 20
                                radius: 16
                                color: window.surfaceLow
                                RowLayout {
                                    id: discRow
                                    anchors.fill: parent
                                    anchors.margins: 10
                                    anchors.leftMargin: 14
                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 2
                                        Text {
                                            text: "局域网自动发现与接收端通告"
                                            color: window.ink
                                            font.pixelSize: 14
                                            font.weight: Font.Medium
                                        }
                                        Text {
                                            text: "使用 UDP 组播 " + ui.discoveryGroup + ":" + ui.discoveryPort + "（TTL=1），接收服务运行时持续生效"
                                            color: window.inkMuted
                                            font.pixelSize: 12
                                        }
                                    }
                                    Switch {
                                        checked: settingsDraft.discovery
                                        onToggled: settingsDraft.discovery = checked
                                    }
                                }
                            }
                        }

                        MD3Card {
                            Label {
                                text: "接收限制与会话安全"
                                color: window.ink
                                font.pixelSize: 16
                                font.weight: Font.DemiBold
                            }
                            GridLayout {
                                Layout.fillWidth: true
                                columns: 3
                                columnSpacing: 16
                                rowSpacing: 10

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "配对窗口时限（10–600 秒）" }
                                    TextField {
                                        Layout.fillWidth: true
                                        text: settingsDraft.pairTimeoutText
                                        validator: IntValidator { bottom: 10; top: 600 }
                                        onTextEdited: settingsDraft.pairTimeoutText = text
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "会话空闲失效（10–3600 秒）" }
                                    TextField {
                                        Layout.fillWidth: true
                                        text: settingsDraft.idleTimeoutText
                                        validator: IntValidator { bottom: 10; top: 3600 }
                                        onTextEdited: settingsDraft.idleTimeoutText = text
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "单文件接收上限（1–" + ui.maxReceiveMiB + " MiB）" }
                                    TextField {
                                        objectName: "maxReceiveSetting"
                                        Layout.fillWidth: true
                                        text: settingsDraft.maxReceiveText
                                        validator: IntValidator { bottom: 1; top: ui.maxReceiveMiB }
                                        onTextEdited: settingsDraft.maxReceiveText = text
                                    }
                                }
                            }

                            Rectangle {
                                visible: ui.receiverRunning && (
                                    settingsDraft.host !== ui.settings.host ||
                                    parseInt(settingsDraft.portText) !== ui.settings.port ||
                                    parseInt(settingsDraft.idleTimeoutText) !== ui.settings.idle_timeout ||
                                    parseInt(settingsDraft.maxReceiveText) !== ui.settings.max_receive_mib
                                )
                                Layout.fillWidth: true
                                implicitHeight: warnText.implicitHeight + 18
                                radius: 14
                                color: window.warningContainer
                                Text {
                                    id: warnText
                                    anchors.fill: parent
                                    anchors.margins: 9
                                    text: "提示：修改监听地址、传输端口、空闲时限或接收上限后，保存将重启接收服务并重置现有临时会话。"
                                    color: window.warning
                                    font.pixelSize: 12
                                    wrapMode: Text.Wrap
                                }
                            }

                            RowLayout {
                                spacing: 10
                                MD3Button {
                                    objectName: "saveSettingsButton"
                                    text: "保存并应用设置"
                                    iconName: "check_circle"
                                    variant: "filled"
                                    enabled: !ui.receiverBusy && !ui.senderBusy && !ui.closing
                                    onClicked: backend.saveSettings({
                                        host: settingsDraft.host,
                                        name: settingsDraft.name.trim(),
                                        port: parseInt(settingsDraft.portText) || 0,
                                        pair_port: parseInt(settingsDraft.pairPortText) || 0,
                                        discovery: settingsDraft.discovery,
                                        pair_timeout: parseInt(settingsDraft.pairTimeoutText) || 0,
                                        idle_timeout: parseInt(settingsDraft.idleTimeoutText) || 0,
                                        max_receive_mib: parseInt(settingsDraft.maxReceiveText) || 0
                                    })
                                }
                                MD3Button {
                                    text: "还原未保存修改"
                                    variant: "text"
                                    onClicked: settingsDraft.syncFromSettings()
                                }
                            }
                        }

                        // PKCS#8 Passphrase Protection Card
                        MD3Card {
                            RowLayout {
                                Layout.fillWidth: true
                                MIcon { name: "key"; color: window.primary; size: 20 }
                                Label {
                                    text: "私钥口令保护 (PKCS#8 · PBES2)"
                                    color: window.ink
                                    font.pixelSize: 16
                                    font.weight: Font.DemiBold
                                }
                                Item { Layout.fillWidth: true }
                                Chip {
                                    showDot: true
                                    dotColor: ui.keysEncrypted ? window.success : "#8d8fa3"
                                    bg: ui.keysEncrypted ? window.successContainer : window.surfaceHigh
                                    fg: ui.keysEncrypted ? window.success : window.inkMuted
                                    text: ui.keysEncrypted ? "已启用口令加密" : "未加密（仅 0o600 隔离）"
                                }
                            }

                            SubText {
                                text: "启用后，本机接收私钥与发送私钥均采用 PKCS#8 + PBES2（加盐 PBKDF2-HMAC-SHA256 与 AES-256）加密落盘；下次启动应用需输入口令解锁到内存。"
                            }

                            GridLayout {
                                Layout.fillWidth: true
                                columns: ui.keysEncrypted ? 3 : 2
                                columnSpacing: 14
                                rowSpacing: 10

                                ColumnLayout {
                                    visible: ui.keysEncrypted
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "当前口令" }
                                    TextField {
                                        id: oldPassInput
                                        Layout.fillWidth: true
                                        echoMode: TextInput.Password
                                        placeholderText: "验证旧口令"
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: ui.keysEncrypted ? "新口令（留空则移除口令）" : "设置保护口令（至少 6 位）" }
                                    TextField {
                                        id: newPassInput
                                        Layout.fillWidth: true
                                        echoMode: TextInput.Password
                                        placeholderText: "至少 6 个字符"
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 4
                                    FieldLabel { text: "确认新口令" }
                                    TextField {
                                        id: confirmPassInput
                                        Layout.fillWidth: true
                                        echoMode: TextInput.Password
                                        placeholderText: "再次输入新口令"
                                    }
                                }
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10
                                MD3Button {
                                    objectName: "updatePassphraseButton"
                                    text: ui.keysEncrypted ? "更新私钥口令" : "启用 PKCS#8 口令加密"
                                    iconName: "shield_lock"
                                    variant: "tonal"
                                    enabled: !ui.receiverBusy && !ui.senderBusy && !ui.keysLocked && !ui.closing
                                    onClicked: {
                                        backend.updateKeyPassphrase(oldPassInput.text, newPassInput.text, confirmPassInput.text)
                                        oldPassInput.text = ""
                                        newPassInput.text = ""
                                        confirmPassInput.text = ""
                                    }
                                }
                                SubText {
                                    visible: ui.keySecurityStatus.length > 0
                                    text: ui.keySecurityStatus
                                }
                            }
                        }

                        Item { Layout.preferredHeight: 20 }
                    }
                }
            }

            ParallelAnimation {
                id: pageEnterAnim
                NumberAnimation {
                    target: pageStack
                    property: "opacity"
                    from: 0.0
                    to: 1.0
                    duration: 160
                    easing.type: Easing.OutCubic
                }
                NumberAnimation {
                    target: pageStack
                    property: "y"
                    from: 8
                    to: 0
                    duration: 160
                    easing.type: Easing.OutCubic
                }
            }
        }
    }

    // ── Global PKCS#8 Private Key Unlock Dialog ──────────────────────────
    Dialog {
        id: unlockKeyDialog
        modal: true
        anchors.centerIn: parent
        visible: ui.keysLocked
        closePolicy: Popup.NoAutoClose
        width: 420
        padding: 24
        background: Rectangle {
            radius: 28
            color: window.surfaceCard
            border.width: 1
            border.color: window.outlineVariant
        }
        contentItem: ColumnLayout {
            spacing: 14
            RowLayout {
                spacing: 10
                MIcon { name: "shield_lock"; color: window.primary; size: 24 }
                Label {
                    text: "解锁本机私钥"
                    color: window.ink
                    font.pixelSize: 18
                    font.weight: Font.Bold
                }
            }
            SubText {
                text: "检测到本机私钥已启用 PKCS#8 口令加密，请输入口令解锁后开始收发（口令仅驻留本次运行内存，不落盘）。"
            }
            TextField {
                id: unlockPassField
                Layout.fillWidth: true
                echoMode: TextInput.Password
                placeholderText: "输入私钥解锁口令"
                onAccepted: {
                    backend.unlockKeys(text)
                    text = ""
                }
            }
            Label {
                visible: ui.unlockError.length > 0
                text: ui.unlockError
                color: window.errorColor
                font.pixelSize: 12
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                MD3Button {
                    objectName: "unlockKeysButton"
                    text: "解锁私钥"
                    iconName: "key"
                    variant: "filled"
                    onClicked: {
                        backend.unlockKeys(unlockPassField.text)
                        unlockPassField.text = ""
                    }
                }
            }
        }
    }

    // ── Global Incoming Pairing Approval Dialog (Visible from any tab!) ──
    Dialog {
        id: globalPairDialog
        modal: true
        anchors.centerIn: parent
        visible: ui.canApprove && ui.role !== "receive"
        closePolicy: Popup.NoAutoClose
        width: 400
        padding: 24
        background: Rectangle {
            radius: 28
            color: window.surfaceCard
            border.width: 1
            border.color: window.outlineVariant
        }
        contentItem: ColumnLayout {
            spacing: 16
            RowLayout {
                spacing: 10
                MIcon { name: "shield_lock"; color: window.primary; size: 24 }
                Label {
                    text: "收到安全配对请求"
                    color: window.ink
                    font.pixelSize: 18
                    font.weight: Font.Bold
                }
            }
            SubText {
                text: "请核对发送端显示的六位配对码是否与下方一致，一致后点击允许建立临时加密会话。"
            }
            CodeBadge {
                Layout.alignment: Qt.AlignHCenter
                code: ui.receiverCode
                caption: "接收端配对码"
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                MD3Button {
                    text: "拒绝"
                    variant: "outlined"
                    onClicked: backend.cancelReceiverPairing()
                }
                MD3Button {
                    text: "六码一致，允许配对"
                    iconName: "check_circle"
                    variant: "filled"
                    onClicked: backend.approvePairing()
                }
            }
        }
    }

    // ── MD3 Floating Snackbar Toast ──────────────────────────────────────
    Rectangle {
        id: snackbar
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: toastState.shown ? 24 : -60
        opacity: toastState.shown ? 1.0 : 0.0
        implicitWidth: Math.min(540, snackRow.implicitWidth + 32)
        implicitHeight: 44
        radius: 22
        color: toastState.tone === "error" ? window.errorColor
             : (toastState.tone === "success" ? window.success : "#2f303e")
        Behavior on anchors.bottomMargin { NumberAnimation { duration: 220; easing.type: Easing.OutCubic } }
        Behavior on opacity { NumberAnimation { duration: 180 } }

        RowLayout {
            id: snackRow
            anchors.centerIn: parent
            spacing: 8
            MIcon {
                name: toastState.tone === "error" ? "close"
                    : (toastState.tone === "success" ? "check_circle" : "shield_lock")
                color: "#ffffff"
                size: 18
            }
            Text {
                text: toastState.text
                color: "#ffffff"
                font.pixelSize: 13
                font.weight: Font.Medium
            }
        }
    }
}
