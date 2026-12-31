package com.github.costinm.dmesh.chat;

import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;
import android.util.Log;

import com.github.costinm.dmesh.DirectBinder;
import com.github.costinm.dmesh.Fval4Codec;
import com.github.costinm.dmesh.MeshService;
import com.github.costinm.dmesh.MeshStream;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * ChatService receives bounded FVal4 messages from the mesh over DirectBinder.
 */
public class ChatService extends MeshService {
    private static final String TAG = "DMeshChat";

    @Override
    protected boolean onDirectStream(MeshStream request, IBinder callback, Parcel reply)
            throws RemoteException {
        if (request == null) return false;
        String method = request.method == null ? "" : request.method;
        String text = request.data.getString("text", request.data.getString("txt", ""));
        if (text.isEmpty() && request.payload != null && request.payload.length > 0) {
            try {
                Object decoded = Fval4Codec.decodeValue(request.payload);
                if (decoded instanceof Map) {
                    Map<?, ?> map = (Map<?, ?>) decoded;
                    Object data = map.get("data");
                    if (data instanceof Map) {
                        Object t = ((Map<?, ?>) data).get("text");
                        if (t instanceof String) text = (String) t;
                    }
                }
            } catch (IllegalArgumentException error) {
                Log.w(TAG, "invalid FVal4 chat payload", error);
                return false;
            }
        }
        Log.d(TAG, "fval4 command " + method + " text=" + text);
        MeshStream response = new MeshStream("chat.message");
        response.id = request.id;
        response.replyTo = request.id;
        response.encoding = MeshStream.ENCODING_FVAL4;
        response.data.putString("from", "app-chat");
        response.data.putString("text", text);
        LinkedHashMap<Object, Object> body = new LinkedHashMap<>();
        body.put("from", "app-chat");
        body.put("text", text);
        LinkedHashMap<Object, Object> root = new LinkedHashMap<>();
        root.put("method", "chat.message");
        if (request.id != null) root.put("id", request.id);
        root.put("data", body);
        response.payload = Fval4Codec.encodeValue(root);
        if (callback != null) {
            DirectBinder.transactAsync(callback, DirectBinder.TRANSACT_EVENT, response, null, null);
            return true;
        }
        if (reply != null) {
            DirectBinder.writeReply(reply, response);
            return true;
        }
        return true;
    }
}
