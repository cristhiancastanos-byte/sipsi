package mx.uabc.sipsi.vista;

import jakarta.enterprise.context.RequestScoped;
import jakarta.faces.application.FacesMessage;
import jakarta.faces.context.FacesContext;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import mx.uabc.sipsi.negocio.AuthServicio;

@Named
@RequestScoped
public class LogoutBean {

    @Inject
    private AuthServicio authServicio;

    public String cerrarSesion() {
        authServicio.logout();
        FacesContext.getCurrentInstance().addMessage(null,
                new FacesMessage(FacesMessage.SEVERITY_INFO, "Sesión cerrada correctamente", null));
        FacesContext.getCurrentInstance().getExternalContext().getFlash().setKeepMessages(true);
        return "/login.xhtml?faces-redirect=true";
    }
}