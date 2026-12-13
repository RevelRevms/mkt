# wisp-sync : sincroniza este MikroTik con el panel (Supabase)
# RouterOS 7.13 o superior (usa :serialize/:deserialize). Lo ejecuta el scheduler "wisp-sync" cada 2 min.
# 1) Envia leases DHCP, simple queues y datos del sistema.
# 2) Recibe: IPs con pago pendiente (aviso), IPs suspendidas (corte),
#    y clientes nuevos/modificados (queue + lease estatico).
# Si lo pega a mano: System > Scripts > + > Name: wisp-sync >
#   Policy: ftp, read, write, policy, test > pegue todo en Source.

:local sbUrl "{{SB_URL}}"
:local sbKey "{{SB_KEY}}"
:local secret "{{SECRET}}"
# "no" = no verifica el certificado HTTPS (vea la guia para activarlo)
:local chk "no"

:if ([:len [/system script job find where script="wisp-sync"]] > 1) do={ :error "wisp-sync ya esta en ejecucion" }

:global wispFallos
:if ([:typeof $wispFallos] != "num") do={ :set wispFallos 0 }

# deja solo caracteres seguros para JSON
:local limpiar do={
  :local ok "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,:;_-/()#@+*=[]"
  :local s [:tostr $1]
  :local o ""
  :if ([:len $s] > 0) do={
    :for i from=0 to=([:len $s] - 1) do={
      :local ch [:pick $s $i]
      :if ([:typeof [:find $ok $ch]] = "num") do={ :set o ($o . $ch) } else={ :set o ($o . "_") }
    }
  }
  :return $o
}

# ---------- 1. Foto del router ----------
:local leases ({})
:foreach i in=[/ip dhcp-server lease find] do={
  :local l [/ip dhcp-server lease get $i]
  :local it ({})
  :set ($it->"ip") [:tostr ($l->"address")]
  :set ($it->"mac") [:tostr ($l->"mac-address")]
  :set ($it->"host") [$limpiar ($l->"host-name")]
  :set ($it->"status") [:tostr ($l->"status")]
  :set ($it->"dynamic") [:tostr ($l->"dynamic")]
  :set ($it->"comment") [:tostr ($l->"comment")]
  :set ($leases->[:len $leases]) $it
}

:local queues ({})
:foreach i in=[/queue simple find where dynamic=no] do={
  :local q [/queue simple get $i]
  :local it ({})
  :set ($it->"name") [:tostr ($q->"name")]
  :set ($it->"parent") [:tostr ($q->"parent")]
  :set ($it->"target") [:tostr ($q->"target")]
  :set ($it->"max") [:tostr ($q->"max-limit")]
  :set ($it->"rate") [:tostr ($q->"rate")]
  :set ($it->"disabled") [:tostr ($q->"disabled")]
  :set ($it->"comment") [:tostr ($q->"comment")]
  :set ($queues->[:len $queues]) $it
}

:local d ({})
:set ($d->"leases") $leases
:set ($d->"queues") $queues
:set ($d->"identity") [$limpiar [/system identity get name]]
:set ($d->"version") [:tostr [/system resource get version]]
:set ($d->"uptime") [:tostr [/system resource get uptime]]
:set ($d->"cpu") [:tostr [/system resource get cpu-load]]
:set ($d->"board") [$limpiar [/system resource get board-name]]
:set ($d->"aviso_hits") [:len [/ip firewall address-list find where list="wisp_visto"]]

:local body ({})
:set ($body->"p_secret") $secret
:set ($body->"p_data") $d

:local res
:local okNet true
:do {
  :set res [/tool fetch url=($sbUrl . "/rest/v1/rpc/router_sync") http-method=post http-header-field=("apikey: " . $sbKey . ",Content-Type: application/json") http-data=[:serialize to=json $body] output=user as-value check-certificate=$chk]
} on-error={ :set okNet false }

:if (!$okNet) do={
  :set wispFallos ($wispFallos + 1)
  :log warning ("wisp-sync: sin respuesta del panel (intento " . $wispFallos . ")")
  # Si el panel no responde por ~1 hora se levantan los cortes (no se castiga a nadie por una falla)
  :if ($wispFallos >= 30) do={ /ip firewall address-list remove [find where list="wisp_corte"] }
}

:if ($okNet) do={
  :set wispFallos 0
  :local data [:deserialize from=json ($res->"data")]
  :local avisoUrl [:tostr ($data->"aviso_url")]
  :local intervalo [:tostr ($data->"intervalo")]

  # ---------- 2. Cada cuanto se repite el aviso ----------
  :if ([:len $intervalo] > 0) do={
    :local fr [/ip firewall filter find where comment="wisp: marcar aviso visto"]
    :if ([:len $fr] > 0) do={
      :if ([/ip firewall filter get [:pick $fr 0] address-list-timeout] != [:totime $intervalo]) do={
        /ip firewall filter set $fr address-list-timeout=[:totime $intervalo]
      }
    }
  }

  # ---------- 3. Lista de aviso (pago pendiente) ----------
  :local quiere ({})
  :foreach a in=($data->"aviso") do={ :set ($quiere->[:tostr ($a->"ip")]) [:tostr ($a->"t")] }

  :foreach e in=[/ip firewall address-list find where list="wisp_aviso"] do={
    :local ip [:tostr [/ip firewall address-list get $e address]]
    :if ([:typeof ($quiere->$ip)] = "nothing") do={ /ip firewall address-list remove $e }
  }
  :foreach ip,t in=$quiere do={
    :if ([:len [/ip firewall address-list find where list="wisp_aviso" and address=$ip]] = 0) do={
      /ip firewall address-list add list=wisp_aviso address=$ip comment="wisp"
    }
  }

  # Reglas del proxy: cada IP se redirige a su propia pagina de aviso
  :foreach r in=[/ip proxy access find where comment~"^wisp-aviso "] do={
    :local c [/ip proxy access get $r comment]
    :local ip [:pick $c 11 [:len $c]]
    :local t ($quiere->$ip)
    :local url ($avisoUrl . "\3Ft=" . $t)
    :if ([:typeof $t] = "nothing" or [:len $avisoUrl] = 0 or [/ip proxy access get $r action-data] != $url) do={
      /ip proxy access remove $r
    }
  }
  :if ([:len $avisoUrl] > 0) do={
    :foreach ip,t in=$quiere do={
      :if ([:len [/ip proxy access find where comment=("wisp-aviso " . $ip)]] = 0) do={
        /ip proxy access add src-address=$ip action=redirect action-data=($avisoUrl . "\3Ft=" . $t) comment=("wisp-aviso " . $ip)
      }
    }
  }

  # ---------- 4. Lista de corte (servicio suspendido) ----------
  :local cortar ({})
  :foreach ip in=($data->"corte") do={ :set ($cortar->[:tostr $ip]) true }

  :foreach e in=[/ip firewall address-list find where list="wisp_corte"] do={
    :local ip [:tostr [/ip firewall address-list get $e address]]
    :if ([:typeof ($cortar->$ip)] = "nothing") do={ /ip firewall address-list remove $e }
  }
  :foreach ip,v in=$cortar do={
    :if ([:len [/ip firewall address-list find where list="wisp_corte" and address=$ip]] = 0) do={
      /ip firewall address-list add list=wisp_corte address=$ip comment="wisp"
      # cerrar conexiones abiertas (fasttrack) para que el corte sea inmediato
      :do { /ip firewall connection remove [find where src-address~("^" . $ip . ":")] } on-error={}
      :log info ("wisp-sync: servicio suspendido para " . $ip)
    }
  }

  # ---------- 5. Clientes nuevos o modificados ----------
  # Parametros de las queues NUEVAS (se configuran en el panel > Ajustes)
  :local qc ($data->"qcfg")
  :local qParent [:tostr ($qc->"parent")]
  :local qType [:tostr ($qc->"tipo")]
  :local qPrio [:tostr ($qc->"prio")]
  :if ([:len $qParent] > 0 and [:len [/queue simple find where name=$qParent]] = 0) do={
    :log warning ("wisp-sync: la queue padre '" . $qParent . "' no existe; las nuevas quedaran sin padre")
    :set qParent ""
  }

  :local acks ({})
  :foreach c in=($data->"cambios") do={
    :local cid [:tostr ($c->"id")]
    :local tag ("wisp:" . $cid)
    :local ip [:tostr ($c->"ip")]
    :local mac [:tostr ($c->"mac")]
    :local qn [:tostr ($c->"queue")]
    :local ml [:tostr ($c->"max")]
    :local ok true
    :local msg ""

    :if ([:tostr ($c->"borrar")] = "true") do={
      # solo se borra lo que el panel creo o adopto (lleva su etiqueta)
      :do { /queue simple remove [find where comment=$tag] } on-error={ :set ok false; :set msg "no se pudo borrar la queue" }
      :do { /ip dhcp-server lease remove [find where comment=$tag] } on-error={ :set ok false; :set msg "no se pudo borrar el lease" }
      :do { /interface wireless access-list remove [find where comment=$tag] } on-error={}
    } else={
      # --- simple queue: se ADOPTA la existente (misma IP) y solo se toca max-limit ---
      :do {
        :local q [/queue simple find where comment=$tag]
        :if ([:len $q] = 0) do={ :set q [/queue simple find where target=($ip . "/32")] }
        :if ([:len $q] = 0) do={
          :if ([:len $qParent] > 0) do={
            /queue simple add name=$qn target=($ip . "/32") max-limit=$ml parent=$qParent comment=$tag
          } else={
            /queue simple add name=$qn target=($ip . "/32") max-limit=$ml comment=$tag
          }
          :local nq [/queue simple find where comment=$tag]
          :if ([:len $qType] > 0) do={ /queue simple set $nq queue=$qType }
          :if ([:len $qPrio] > 0) do={ /queue simple set $nq priority=$qPrio }
        } else={
          /queue simple set [:pick $q 0] max-limit=$ml comment=$tag
        }
      } on-error={ :set ok false; :set msg "error en la queue (nombre repetido o limite invalido)" }

      # --- lease estatico (IP fija para la MAC del CPE) ---
      :if ($ok and ([:len $mac] > 0)) do={
        :do {
          :local l [/ip dhcp-server lease find where comment=$tag]
          :if ([:len $l] = 0) do={
            :local dl [/ip dhcp-server lease find where mac-address=$mac]
            :if ([:len $dl] > 0) do={
              :if ([/ip dhcp-server lease get [:pick $dl 0] dynamic]) do={
                /ip dhcp-server lease make-static [:pick $dl 0]
              }
              :set l [/ip dhcp-server lease find where mac-address=$mac and dynamic=no]
            }
          }
          :if ([:len $l] = 0) do={
            /ip dhcp-server lease add address=$ip mac-address=$mac comment=$tag
          } else={
            /ip dhcp-server lease set [:pick $l 0] address=$ip mac-address=$mac comment=$tag
          }
        } on-error={ :set ok false; :set msg "error en el lease DHCP (IP o MAC ya usada)" }

        # --- permitir al CPE en la access-list inalambrica (default-authentication=no) ---
        :do {
          :if ([:len [/interface wireless access-list find where mac-address=$mac]] = 0) do={
            /interface wireless access-list add mac-address=$mac comment=$tag
          }
        } on-error={ :log warning ("wisp-sync: no se pudo agregar " . $mac . " a la access-list") }
      }
    }

    :local a ({})
    :set ($a->"id") $cid
    :set ($a->"rev") [:tonum ($c->"rev")]
    :set ($a->"ok") $ok
    :set ($a->"msg") $msg
    :set ($acks->[:len $acks]) $a
    :log info ("wisp-sync: cliente " . $qn . " (" . $ip . ") -> " . [:tostr $ok] . " " . $msg)
  }

  :if ([:len $acks] > 0) do={
    :local b ({})
    :set ($b->"p_secret") $secret
    :set ($b->"p_res") $acks
    :do {
      /tool fetch url=($sbUrl . "/rest/v1/rpc/router_ack") http-method=post http-header-field=("apikey: " . $sbKey . ",Content-Type: application/json") http-data=[:serialize to=json $b] output=user as-value check-certificate=$chk
    } on-error={ :log warning "wisp-sync: no se pudo confirmar los cambios al panel" }
  }
}
