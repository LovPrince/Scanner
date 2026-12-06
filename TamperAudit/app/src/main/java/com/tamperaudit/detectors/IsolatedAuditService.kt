package com.tamperaudit.detectors

import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import java.util.concurrent.Executors

class IsolatedAuditService : Service() {

    private val executor = Executors.newSingleThreadExecutor()

    private val incomingHandler = object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            if (msg.what != MSG_RUN_AUDIT) {
                super.handleMessage(msg)
                return
            }
            val replyTo = msg.replyTo ?: return
            executor.execute {
                val bundle = runIsolatedChecks()
                val reply = Message.obtain(null, MSG_AUDIT_RESULT).apply {
                    data = bundle
                }
                runCatching { replyTo.send(reply) }
            }
        }
    }

    private val messenger = Messenger(incomingHandler)

    override fun onBind(intent: Intent?): IBinder = messenger.binder

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun runIsolatedChecks(): Bundle {
        val snapshot = NativeTamperDetector.collectIsolatedSnapshot()
        return Bundle().apply {
            putInt(KEY_UID, Process.myUid())
            putBoolean(KEY_LIB_LOADED, snapshot.libraryLoaded)
            putStringArrayList(KEY_FINDINGS, ArrayList(snapshot.findings))
            putStringArrayList(KEY_PROPS, ArrayList(snapshot.props))
            putInt(KEY_TRACER_PID, snapshot.tracerPid)
        }
    }

    companion object {
        const val MSG_RUN_AUDIT = 1
        const val MSG_AUDIT_RESULT = 2
        const val KEY_UID = "uid"
        const val KEY_LIB_LOADED = "lib_loaded"
        const val KEY_FINDINGS = "findings"
        const val KEY_PROPS = "props"
        const val KEY_TRACER_PID = "tracer_pid"
    }
}
