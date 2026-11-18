package dev.localguard;

import android.net.*;
import java.io.*;
import java.net.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class Upstream implements Closeable {
    // Con EDNS limitado a 1232 bytes, una respuesta UDP legítima cabe de sobra.
    // El buffer se reutiliza por hilo para no reservar 64 KB por consulta.
    private static final int UDP_BUFFER=4096;
    private static final ThreadLocal<byte[]> UDP_BUFFERS=
        ThreadLocal.withInitial(() -> new byte[UDP_BUFFER]);
    private final GuardService service;
    private final ConnectivityManager connectivity;
    private final Set<Closeable> sockets=ConcurrentHashMap.newKeySet();
    private volatile boolean closed;
    // Última red por la que se resolvió bien; se prueba primero.
    private volatile Network lastGood;
    public Upstream(GuardService service) {
        this.service=service;connectivity=service.getSystemService(ConnectivityManager.class);
    }
    public Network network() throws IOException { return candidates().get(0); }
    // Redes físicas utilizables, de mejor a peor: la activa, y luego por puntuación.
    // Con Wi-Fi y datos móviles a la vez, vincular un socket a una red que no es la
    // predeterminada puede fallar con EACCES, por eso se devuelven todas y quien
    // resuelve prueba la siguiente si una falla.
    private List<Network> candidates() throws IOException {
        List<Network> result=new ArrayList<>();
        Network active=connectivity.getActiveNetwork();
        if (usable(active)) result.add(active);
        List<Network> others=new ArrayList<>();
        for (Network candidate:connectivity.getAllNetworks())
            if (!candidate.equals(active) && usable(candidate)) others.add(candidate);
        others.sort((a,b)->Integer.compare(rank(b),rank(a)));
        result.addAll(others);
        if (result.isEmpty()) throw new IOException("No hay una red con Internet");
        return result;
    }
    // Validada pesa más que el tipo de transporte; entre iguales, Wi-Fi/Ethernet antes que móvil.
    private int rank(Network network) {
        NetworkCapabilities capabilities=connectivity.getNetworkCapabilities(network);
        if (capabilities==null) return -1;
        int rank=0;
        if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) rank+=2;
        if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) rank+=1;
        return rank;
    }
    private boolean usable(Network network) {
        if (network==null) return false;
        NetworkCapabilities capabilities=connectivity.getNetworkCapabilities(network);
        return capabilities!=null && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }
    private void track(Closeable socket) throws IOException {
        sockets.add(socket);
        if (closed) { sockets.remove(socket);socket.close();throw new IOException("Servicio detenido"); }
    }
    public byte[] resolve(byte[] query,String primary) throws IOException {
        byte[] outgoing=Dns.limitEdns(query);
        String secondary=primary.equals("1.1.1.1")?"1.0.0.1":primary.equals("9.9.9.9")?"149.112.112.112":"8.8.4.4";
        List<Network> networks=candidates();
        Network preferred=lastGood;
        if (preferred!=null && networks.remove(preferred)) networks.add(0,preferred);
        IOException last=null;
        for (String address:new String[]{primary,secondary}) {
            for (Network network:networks) {
                if (closed) throw new IOException("Servicio detenido");
                try {
                    byte[] response=outgoing.length>1232?tcp(outgoing,address,network):udp(outgoing,address,network);
                    if (!Dns.matches(query,response)) throw new IOException("Respuesta DNS inválida");
                    if ((Dns.u16(response,2)&0x0200)!=0) response=tcp(outgoing,address,network);
                    if (!Dns.matches(query,response)) throw new IOException("Respuesta DNS TCP inválida");
                    lastGood=network;
                    return response;
                } catch (IOException exception) {
                    last=exception;
                    if (network.equals(lastGood)) lastGood=null;
                }
            }
        }
        throw last!=null?last:new IOException("DNS sin respuesta");
    }
    private byte[] udp(byte[] query,String address,Network network) throws IOException {
        DatagramSocket socket=new DatagramSocket(null);track(socket);
        try {
            if (!service.protect(socket)) throw new IOException("No se pudo proteger el socket UDP");
            network.bindSocket(socket);socket.bind(new InetSocketAddress(0));socket.setSoTimeout(1800);
            socket.connect(InetAddress.getByName(address),53);
            socket.send(new DatagramPacket(query,query.length));
            byte[] buffer=UDP_BUFFERS.get();DatagramPacket reply=new DatagramPacket(buffer,buffer.length);
            socket.receive(reply);
            // Si llenó el buffer, la respuesta pudo quedar cortada: se pide por TCP.
            if (reply.getLength()==buffer.length) return Dns.truncated(query);
            return java.util.Arrays.copyOf(buffer,reply.getLength());
        } finally { sockets.remove(socket);socket.close(); }
    }
    private byte[] tcp(byte[] query,String address,Network network) throws IOException {
        Socket socket=new Socket();track(socket);
        try {
            if (!service.protect(socket)) throw new IOException("No se pudo proteger el socket TCP");
            network.bindSocket(socket);socket.connect(new InetSocketAddress(address,53),1800);socket.setSoTimeout(1800);
            DataOutputStream output=new DataOutputStream(socket.getOutputStream());
            output.writeShort(query.length);output.write(query);output.flush();
            DataInputStream input=new DataInputStream(socket.getInputStream());
            int length=input.readUnsignedShort();
            if (length<12) throw new IOException("Respuesta TCP demasiado corta");
            byte[] result=new byte[length];input.readFully(result);return result;
        } finally { sockets.remove(socket);socket.close(); }
    }
    @Override public void close() {
        closed=true;
        for (Closeable socket:sockets) try { socket.close(); } catch (IOException ignored) { }
        sockets.clear();
    }
}
