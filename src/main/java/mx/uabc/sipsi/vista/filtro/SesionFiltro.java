package mx.uabc.sipsi.vista.filtro;

import jakarta.servlet.*;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;

@WebFilter(filterName="SesionFiltro", urlPatterns={"/pages/*"})
public class SesionFiltro implements Filter {
    @Override public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse res = (HttpServletResponse) response;

        // Permitir recursos estáticos de JSF y /resources/*
        String uri = req.getRequestURI();
        if (uri.contains("/javax.faces.resource/") || uri.contains("/resources/")) {
            chain.doFilter(request, response);
            return;
        }

        // No-cache para que "Atrás" no muestre privadas
        res.setHeader("Cache-Control","no-cache, no-store, must-revalidate");
        res.setHeader("Pragma","no-cache");
        res.setDateHeader("Expires", 0);

        HttpSession ses = req.getSession(false);
        boolean logged = (ses != null && ses.getAttribute("usuario") != null); // <- MISMA llave

        if (!logged) {
            res.sendRedirect(req.getContextPath() + "/login.xhtml?expired=1");
            return;
        }
        chain.doFilter(request, response);
    }
}
