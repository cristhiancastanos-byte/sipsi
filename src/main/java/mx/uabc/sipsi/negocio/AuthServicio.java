package mx.uabc.sipsi.negocio;

import at.favre.lib.crypto.bcrypt.BCrypt;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.faces.context.ExternalContext;
import jakarta.faces.context.FacesContext;
import jakarta.servlet.http.HttpSession;
import mx.uabc.sipsi.entidad.Usuario;
import mx.uabc.sipsi.persistencia.UsuarioDAO;

@ApplicationScoped
public class AuthServicio {

    @Inject
    UsuarioDAO usuarioDAO;

    @Inject
    EntityManager em;

    /** Alias para compatibilidad con el código que llama autenticar(...). */
    public ResultadoLogin autenticar(String usuarioOCorreo, String passwordPlano) {
        return iniciarSesion(usuarioOCorreo, passwordPlano);
    }


    /** Lógica real de inicio de sesión. */
    public ResultadoLogin iniciarSesion(String usuarioOCorreo, String passwordPlano) {
        String in = usuarioOCorreo == null ? "" : usuarioOCorreo.trim();
        String pw = passwordPlano == null ? "" : passwordPlano;

        System.out.println("[AUTH] input='" + in + "' pw.len=" + pw.length());

        if (in.isEmpty() || pw.isEmpty()) return ResultadoLogin.error("Credenciales inválidas");

        Usuario u = usuarioDAO.buscarPorUsuarioOCorreo(in);
        System.out.println("[AUTH] usuarioEncontrado=" + (u != null) +
                (u != null ? " user=" + u.getUsuario() + " activo=" + u.isActivo() +
                        " hash.len=" + (u.getPasswordHash()==null?0:u.getPasswordHash().length()) : ""));

        if (u == null || !u.isActivo()) return ResultadoLogin.error("Credenciales inválidas");

        String hash = u.getPasswordHash();
        boolean ok = false;

        if (hash != null && !hash.isBlank()) {
            try {
                ok = BCrypt.verifyer().verify(pw.toCharArray(), hash).verified;
            } catch (Throwable t) {
                ok = false;
            }
        }

        System.out.println("[AUTH] bcrypt.ok=" + ok);

        if (!ok) return ResultadoLogin.error("Credenciales inválidas");
        return ResultadoLogin.ok(u);
    }

    /** Cierra la sesión actual y deja mensaje flash para login.xhtml */
    public void logout() {
        FacesContext fc = FacesContext.getCurrentInstance();
        ExternalContext ec = fc.getExternalContext();

        HttpSession ses = (HttpSession) ec.getSession(false);
        if (ses != null) ses.invalidate(); // expira sesión

        ec.getFlash().put("logoutOk", "Sesión cerrada correctamente");
        ec.getFlash().setKeepMessages(true);
    }

    /** Resultado compacto de login. */
    public static final class ResultadoLogin {
        private final boolean ok;
        private final String mensaje;
        private final Usuario usuario;

        private ResultadoLogin(boolean ok, String mensaje, Usuario usuario) {
            this.ok = ok; this.mensaje = mensaje; this.usuario = usuario;
        }

        public static ResultadoLogin ok(Usuario u) { return new ResultadoLogin(true, null, u); }
        public static ResultadoLogin error(String m) { return new ResultadoLogin(false, m, null); }

        // Getters (dobles para compatibilidad con diferentes llamadas)
        public boolean isOk() { return ok; }
        public boolean exito() { return ok; }
        public String getMensaje() { return mensaje; }
        public String mensaje() { return mensaje; }
        public Usuario getUsuario() { return usuario; }
        public Usuario usuario() { return usuario; }
    }
}
