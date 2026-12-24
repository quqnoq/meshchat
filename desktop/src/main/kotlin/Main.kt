package com.example.meshchat.desktop

import com.example.meshchat.*
import java.awt.BorderLayout
import java.awt.GridLayout
import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.io.File
import javax.swing.*

private const val TITLE = "MeshChat PC"

fun main(args: Array<String>) {
    // Used by the build to check that the bundled Java runtime has everything needed.
    if (args.firstOrNull() == "--selftest") {
        selfTest()
        return
    }
    SwingUtilities.invokeLater {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName())
            val vault = login() ?: return@invokeLater
            Window(vault).show()
        } catch (e: Exception) {
            JOptionPane.showMessageDialog(null, "Gagal membuka: ${e.message}", TITLE, JOptionPane.ERROR_MESSAGE)
        }
    }
}

fun selfTest() {
    val dir = java.nio.file.Files.createTempDirectory("mc").toFile()
    val a = Vault.create(File(dir, "a"), "kata-sandi-uji-a", "A")
    val b = Vault.create(File(dir, "b"), "kata-sandi-uji-b", "B")
    val toB = a.addContact(b.keyCard()) ?: error("key card failed")
    val opened = Vault.unlock(File(dir, "b"), "kata-sandi-uji-b").open(a.lock("halo", toB))
    check(opened?.text == "halo") { "message failed" }
    dir.deleteRecursively()
    println("selftest OK")
}

// The data file sits next to the program folder, so it travels with the flash disk.
private fun dataFile(): File = File(System.getProperty("meshchat.home", "."), "meshchat-data.bin")

private fun login(): Vault? {
    val file = dataFile()
    while (true) {
        val pass = JPasswordField(24)
        val again = JPasswordField(24)
        val name = JTextField("MeshChat PC", 24)
        val isNew = !file.exists()
        val panel = JPanel(GridLayout(0, 1, 4, 4))
        if (isNew) {
            panel.add(JLabel("Buat kata sandi (minimal ${Vault.MIN_PASSWORD} karakter). Jika lupa, tidak bisa dipulihkan."))
            panel.add(pass)
            panel.add(JLabel("Ulangi kata sandi"))
            panel.add(again)
            panel.add(JLabel("Nama Anda"))
            panel.add(name)
        } else {
            panel.add(JLabel("Kata sandi"))
            panel.add(pass)
        }
        val ok = JOptionPane.showConfirmDialog(null, panel, TITLE, JOptionPane.OK_CANCEL_OPTION)
        if (ok != JOptionPane.OK_OPTION) return null
        val password = String(pass.password)
        try {
            if (!isNew) return Vault.unlock(file, password)
            require(password == String(again.password)) { "Kata sandi tidak sama" }
            return Vault.create(file, password, name.text)
        } catch (e: IllegalArgumentException) {
            JOptionPane.showMessageDialog(null, e.message)
        } catch (e: Exception) {
            JOptionPane.showMessageDialog(null, "Kata sandi salah atau file rusak")
        }
    }
}

private class Window(private val vault: Vault) {
    private val frame = JFrame("$TITLE - ${vault.name}")
    private val model = DefaultListModel<String>()
    private val list = JList(model)
    private val input = JTextArea(4, 40)
    private val log = JTextArea(16, 40)

    fun show() {
        log.isEditable = false
        log.lineWrap = true
        input.lineWrap = true
        list.selectionMode = ListSelectionModel.SINGLE_SELECTION

        val buttons = JPanel(GridLayout(0, 1, 4, 4))
        fun button(text: String, action: () -> Unit) {
            buttons.add(JButton(text).apply {
                addActionListener {
                    try {
                        action()
                    } catch (e: Exception) {
                        say("[!] ${e.message}")
                    }
                }
            })
        }
        button("Kunci pesan & salin") { lockMessage() }
        button("Buka pesan (tempel)") { openMessage() }
        button("Salin kunci saya") {
            copy(vault.keyCard())
            say("[ok] Kunci disalin. Kirim ke teman. PIN saya: ${pinOf(vault.pubDer)}")
        }
        button("Tambah kontak (tempel)") {
            val c = vault.addContact(paste())
            if (c == null) say("[!] Salin dulu teks kunci (MC-KEY) secara utuh")
            else {
                refresh()
                say("[ok] Kontak: ${c.name}. PIN ${pinOf(ub(c.key))}. Verifikasi sebelum percaya")
            }
        }
        button("Verifikasi kontak") { verify() }

        val left = JScrollPane(list).apply { preferredSize = java.awt.Dimension(180, 300) }
        val bottom = JPanel(BorderLayout(6, 6))
        bottom.add(JLabel("Tulis pesan untuk kontak yang dipilih:"), BorderLayout.NORTH)
        bottom.add(JScrollPane(input), BorderLayout.CENTER)
        val root = JPanel(BorderLayout(8, 8))
        root.border = BorderFactory.createEmptyBorder(8, 8, 8, 8)
        root.add(left, BorderLayout.WEST)
        root.add(JScrollPane(log), BorderLayout.CENTER)
        root.add(JPanel(BorderLayout()).apply { add(buttons, BorderLayout.NORTH) }, BorderLayout.EAST)
        root.add(bottom, BorderLayout.SOUTH)

        frame.contentPane = root
        frame.defaultCloseOperation = JFrame.EXIT_ON_CLOSE
        frame.pack()
        frame.setLocationRelativeTo(null)
        refresh()
        frame.isVisible = true
    }

    private fun selected(): Contact? = vault.contacts.values.elementAtOrNull(list.selectedIndex)

    private fun refresh() {
        val i = list.selectedIndex
        model.clear()
        vault.contacts.values.forEach { model.addElement(if (it.verified) "${it.name} ✓" else it.name) }
        list.selectedIndex = if (i in 0 until model.size) i else model.size - 1
    }

    private fun say(text: String) {
        log.append(text + "\n")
        log.caretPosition = log.document.length
    }

    private fun copy(text: String) =
        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)

    private fun paste(): String = try {
        Toolkit.getDefaultToolkit().systemClipboard.getData(DataFlavor.stringFlavor) as String
    } catch (_: Exception) {
        ""
    }

    private fun lockMessage() {
        val c = selected()
        val text = input.text.trim()
        if (c == null || text.isEmpty()) {
            say("[!] Pilih kontak dan tulis pesannya dulu")
            return
        }
        copy(vault.lock(text, c))
        say("Saya -> ${c.name}: $text")
        say("[ok] Disalin. Tempel di WhatsApp")
        input.text = ""
    }

    private fun openMessage() {
        val m = vault.open(paste())
        if (m == null) say("[!] Tidak bisa dibuka: bukan untuk PC ini, sudah lewat 40 jam, atau teksnya terpotong")
        else say("${m.from}${if (m.verified) " ✓" else " (belum diverifikasi)"}: ${m.text}")
    }

    private fun verify() {
        val c = selected() ?: return say("[!] Pilih kontak dulu")
        val text = JTextArea(
            "Kontak: ${c.name}\n\nSidik jari:\n${fpEc(ub(c.key))}\n\nML-DSA:\n${fpPq(c.pq.takeIf { it.isNotEmpty() })}\n\n" +
                "Milik saya:\n${fpEc(vault.pubDer)}\n\nML-DSA saya:\n${fpPq(vault.pqPub)}\n\n" +
                "Cocokkan kedua nilai kontak dengan \"Self\" di HP-nya, lewat telepon.\n" +
                "Tekan Yes hanya kalau sama."
        )
        text.isEditable = false
        val answer = JOptionPane.showConfirmDialog(frame, text, "Verifikasi", JOptionPane.YES_NO_OPTION)
        if (answer == JOptionPane.CLOSED_OPTION) return
        vault.setVerified(c, answer == JOptionPane.YES_OPTION)
        refresh()
    }
}
