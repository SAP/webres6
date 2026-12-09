/* viewer.js - JavaScript for the IPv6 Web Resource Checker viewer HTML page 
 *
 * SPDX-FileCopyrightText: 2026 SAP SE and IPv6 Web Resource Checker contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 */

function getAPIBase() {
  return document.querySelector('link[rel="x-webres6-api"]').getAttribute('href');
}

const timeFormatOptions = { timeZoneName: 'short', hour12: false , month: '2-digit', day: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit'};
/* Load server config
 * this loads and renders messages, browser extensions in remote Selenium, screenshot modes, whois support and more
 */
var srvSupportsScoreboard = false;
var srvSupportsArchiveLinks = false;
var srvArchiveLinkTemplate = function(report_id) { return getAPIBase() + `/report/${report_id}`; };
var serverMaxRetryTime = 180; // seconds - if server indicates that crawl is still in progress, we will retry for up to this time before giving up and showing an error message
async function loadSrvConfig() {
  // load config
  try {
    const resp = await fetch(getAPIBase() + '/serverconfig', { credentials: 'include' });
    if (resp.ok) {
      const srvconfig = await resp.json();
      // render server message (if available)
      if (srvconfig && srvconfig.message) {
        $('#srvmessage').append(srvconfig.message);
        $('#srvmessage').removeClass('template');
      }
      // render privacy policy (if available)
      if (srvconfig && srvconfig.privacy_policy) {
        $('#privacy-policy').html(srvconfig.privacy_policy);
      }
      // update wait time control
      if (srvconfig && srvconfig.max_wait) {
        $('#waitTime').attr('max', srvconfig.max_wait);
      }
      // update client retry time for in-progress responses
      if (srvconfig && srvconfig.crawl_timeout) {
        serverMaxRetryTime = srvconfig.crawl_timeout;
      }
      // If browser extensions are available in remote selenium, show selector
      if (srvconfig && srvconfig.extensions && Array.isArray(srvconfig.extensions) && srvconfig.extensions.length > 0) {
        srvconfig.extensions.forEach(function(ext) {
          $('#extensionSelect').append(
            $('<option>').val(ext).text(ext)
          );
        });
        $('#extensionSelectContainer').removeClass('template');
      }
      // Screenshot selector
      if (srvconfig && srvconfig.screenshot_modes && Array.isArray(srvconfig.screenshot_modes) && srvconfig.screenshot_modes.length > 0) {
        srvconfig.screenshot_modes.forEach(function(mode) {
          $('#screenshotSelect').append(
            $('<option>').val(mode).text(mode.charAt(0).toUpperCase() + mode.slice(1))
          );
        });
        $('#screenshotSelectContainer').removeClass('template');
      }
      // Scoreboard switch
      if (srvconfig && srvconfig.scoreboard) {
        $('#scoreboardSwitchContainer').removeClass('template');
        $('#scoreboard').attr('checked', 'true');
      }
      // Whois switch
      if (srvconfig && srvconfig.whois) {
        $('#whoisSwitchContainer').removeClass('template');
        $('#whoisLookup').attr('checked', 'true');
      }
      // Archive link support
      if (srvconfig && srvconfig.archive) {
        srvSupportsArchiveLinks = true;
        if (srvconfig.archive_url_template) {
          // resolve relative URL template against API base URL
          if (srvconfig.archive_url_template.startsWith('.')) {
            srvconfig.archive_url_template = getAPIBase() + srvconfig.archive_url_template.substring(1);
          }
          srvArchiveLinkTemplate = function(report_id) { return srvconfig.archive_url_template.replace('{report_id}', report_id); };
        } 
      }
      // Scoreboard support
      if (srvconfig && srvconfig.scoreboard) {
        srvSupportsScoreboard = true;
      }
     return true;
    }
  } catch (e) {
    console.error('Failed to load server config:', e);
  }
  return false;
}

/* Helper function to create new results container */
function createResultsDomContainer(url) {
  const domContainerId = Date.now();
  const domContainer = $('#results-template').clone();
  const overview = domContainer.find('.overview');
  domContainer.attr('id', domContainerId);
  overview.children().remove();
  domContainer.find('.url').text(url);
  domContainer.removeClass('template');
  domContainer.insertAfter('#results-template');
  return [domContainer, overview, domContainerId];
}

/* Render JSON dump of IPv6 Web Resource Checker dump */
function renderData(data, domContainer, overview, apiBase=getAPIBase()) {
  // Timestamp
  if (data.ts) {
    const date = new Date(data.ts);
    domContainer.find('.timestamp').html(date.toLocaleString('en-UK', timeFormatOptions));
  }
  // URL
  if(data.url) {
    domContainer.find('.url').text(data.url);
  }
  // set report anchor link
  if (data.ID) {
    domContainer.attr('id', `report:${data.ID}`);
  }
  // Error (if present)
  if (data.error) {
    const errStatus = $('#results-template .overview .status.error').clone();
    if (data.error.match('Timed out receiving message from renderer')) {
      errStatus.find('.placeholder').text('Timeout while loading the web page in the browser. Increase the wait time and try again.');
    } else {
      errStatus.find('.placeholder').text(data.error);
    }
    overview.append(errStatus);
  } else {
    // IPv6 Score
    if (data.ipv6_score != null) {
      const ipv6ScoreStatus = $('#results-template .overview .status.ipv6-score').clone();
      ipv6ScoreStatus.find('meter').attr('value', data.ipv6_score);
      ipv6ScoreStatus.find('.percentage').text(`${(data.ipv6_score * 100).toFixed(1)}%`);
      overview.append(ipv6ScoreStatus);
    }
    // IPv6-Only HTTP Score
    if (data.ipv6_only_http_score !== null) {
      const httpScoreStatus = $('#results-template .overview .status.ipv6only-http-score').clone();
      httpScoreStatus.find('meter').attr('value', (data.ipv6_only_http_score));
      httpScoreStatus.find('.percentage').text(`${(data.ipv6_only_http_score * 100).toFixed(1)}%`);
      overview.append(httpScoreStatus);
    }
    // IPv6-Only DNS Score
    if (data.ipv6_only_dns_score !== null) {
      const dnsScoreStatus = $('#results-template .overview .status.ipv6only-dns-score').clone();
      dnsScoreStatus.find('meter').attr('value', (data.ipv6_only_dns_score));
      dnsScoreStatus.find('.percentage').text(`${(data.ipv6_only_dns_score * 100).toFixed(1)}%`);
      overview.append(dnsScoreStatus);
    }
    // IPv6-Only Score
    if (data.ipv6_only_score !== null) {
      const scoreStatus = $('#results-template .overview .status.ipv6only-score').clone();
      scoreStatus.find('meter').attr('value', (data.ipv6_only_score));
      scoreStatus.find('.percentage').text(`${(data.ipv6_only_score * 100).toFixed(1)}%`);
      scoreStatus.on('click', function() {
        $('.hidden-score').toggleClass('hide');
      });
      overview.append(scoreStatus);
    }
    // Status
    let v6status;
    if (data.ipv6_only_ready === true) {
      v6status = $('#results-template .overview .status.ipv6only-ready').clone();
    } else if (data.ipv6_only_ready === false) {
      v6status = $('#results-template .overview .status.ipv6only-not-ready').clone();
    } else {
      v6status = $('#results-template .overview .status.ipv6only-unknown').clone();
    }
    overview.append(v6status);
  }
  // add screenshot if present
  if (data.screenshot) {
    const screenshot = domContainer.find('.screenshot');
    const img = screenshot.find('img');
    img.attr("src", `data:image/png;base64, ${data.screenshot}`);
    img.attr("alt", `Screenshot of ${data.URL}`);
    screenshot.removeClass('template');
  }
  // render hosts table
  renderHostsTable(data, domContainer.find('.hosts'));
  // set footer
  const footer = domContainer.find('.contents-container-footer');
  if (data.timings) {
    const timingContainer = footer.find('.timings');
    timingContainer.find('.placeholder').text(
      $.map(['crawl', 'screenshot', 'extract', 'dnsprobe', 'whois'], function(label) { return data.timings[label] ? `${label}: ${data.timings[label].toFixed(2)}s` : null; }).join(', ')
    );
    timingContainer.removeClass('template');
  }
  if (apiBase && srvSupportsArchiveLinks && data.ID) {
    const archivelinkContainer = footer.find('.archivelink');
    archivelinkContainer.find('a').attr('href', `#report:${data.ID}`);
    archivelinkContainer.removeClass('template');
  }
  const rawdataContainer = footer.find('.rawdata');
  if (apiBase && srvSupportsArchiveLinks && data.ID) {
    rawdataContainer.find('a').attr('href', srvArchiveLinkTemplate(data.ID));
  } else {
    rawdataContainer.find('a').attr('href', `data:text/json;charset=utf-8;base64,${btoa(JSON.stringify(data, null, 2))}`);
  }
  rawdataContainer.removeClass('template');
}

/* Ugly helper to render hosts data */
function renderHostsTable(data, hostsContainer) {
  if (data.hosts && Object.keys(data.hosts).length > 0) {
    const hostsTable = hostsContainer.find('.hosts_table');
    let hasDNSInfo = false;
    let hasWhoisInfo = false;
    const sortedHosts = Object.keys(data.hosts).sort(function(a, b) {
      if(data.hosts[a].domain_part === data.hosts[b].domain_part){
        return data.hosts[a].local_part.localeCompare(data.hosts[b].local_part);
      } else {
        return data.hosts[a].domain_part.localeCompare(data.hosts[b].domain_part);
      }
    });
    $.each(sortedHosts, function(idx, hostname) {
      let row = $('<tr>');
      let numRows = 1;
      // prepare host stuff
      const info = data.hosts[hostname];
      const ips = info.ips ? Object.keys(info.ips).sort() : [];
      const hostsTableBlock = $('<tbody>').addClass('host-block');
      const hostCells = $('<td rowspan=1 class="hostname host-localpart">').text(info.local_part)
        .add($('<td rowspan=1 class="hostname host-dompart">').text(info.domain_part));
      row.append(hostCells);
      const dnsCell = $('<td rowspan=1 class="dns-status"></td>'); 
      row.append(dnsCell);
      const hostsTableBlockHead = row.find('td');
      // set DNS status
      if (info.dns) {
        hasDNSInfo = true;
        if (info.dns.ipv6_only_ready) {
          dnsCell.addClass('dns-status-ipv6-only-ready');
          if(info.dns.rcode == 'no error' && info.dns.success === true) {
            dnsCell.addClass('dns-status-ipv6-only-ready-aaaa');
          } else if(info.dns.rcode == 'no error' && info.dns.success === false) {
            dnsCell.addClass('dns-status-ipv6-only-ready-no-aaaa');
          }
          // dnsCell.text('✓');
          dnsCell.attr('title', 'Hostname can be resolved from an IPv6-only resolver');
        } else {
          if (info.dns.ipv6_only_ready === undefined) {
            dnsCell.addClass('dns-status-ipv6-only-unknown');
            // dnsCell.text('?');
            dnsCell.attr('title', (info.dns.rcode ? info.dns.rcode : '') + ' - Hostname resolution test from an IPv6-only resolver inconclusive');
          } else {
            dnsCell.addClass('dns-status-not-ipv6-only-ready');
            // dnsCell.text('✘');
            dnsCell.attr('title', (info.dns.rcode ? info.dns.rcode : '') + ' - Hostname cannot be resolved from an IPv6-only resolver');
          }
          if (info.dns.unbound_trace) {
            dnsCell.addClass('clickable')
            dnsCell.on('click', function() {
              showUnboundTrace(hostname, info.dns.unbound_trace);
            });
          }
        }
      }
      // contruct rows for IPs
      function appendRow() {
        hostsTableBlockHead.attr('rowspan', numRows);
        hostsTableBlock.append(row);
        row = $('<tr>');
        numRows++;
      }
      // render IP addresses as rows or print note if none found
      if (ips.length === 0) {
        row.append('<td colspan=2/><td>No IPs</td>');
        appendRow();
      }
      $.each(ips, function(i, ip) {
        // prepare to render protocols as sub-rows
        let pr = info.ips[ip].transport.map(function(v, n, a) {
          return [$('<td class="protocol">').text(v.length>0 ? v[0] : '_'),
                  $('<td class="protocol">').text(v.length>1 ? v[1] : '_')];
        });
        // render IP and whois cells
        const asnCell       = $(`<td rowspan="${pr.length}" class="as-number" />`);
        const asDescrCell   = $(`<td rowspan="${pr.length}" class="as-descr" />`);
        const ipCell        = $('<td>').attr('rowspan', pr.length).addClass('ip-address').addClass(info.ips[ip].address_family.toLowerCase()).text(ip);
        const ipNetnameCell = $('<td>').attr('rowspan', pr.length).addClass('ip-netname').addClass(info.ips[ip].address_family.toLowerCase());
        // add whois info if available
        if (info.ips[ip].whois) {
          hasWhoisInfo = true;
          // fill data
          asnCell.text(info.ips[ip].whois.asn || '');
          asnCell.attr('title', info.ips[ip].whois.asn || '');
          asnCell.addClass('clickable');
          asDescrCell.text(info.ips[ip].whois.asn_description || '');
          asDescrCell.attr('title', info.ips[ip].whois.network.name || '');
          asDescrCell.addClass('clickable');
          ipNetnameCell.text(info.ips[ip].whois.network.name || '');
          ipNetnameCell.attr('title', ip);
          ipNetnameCell.addClass('clickable');
          ipCell.attr('title', info.ips[ip].whois.network.name || '');
          ipCell.addClass('clickable');
          // add toggles
          asnCell.on('click', function(e) { asnCell.addClass('hide'); asDescrCell.removeClass('hide'); } );
          asDescrCell.on('click', function(e) { asDescrCell.addClass('hide'); asnCell.removeClass('hide'); } );
          ipCell.on('click', function(e) { ipCell.addClass('hide'); ipNetnameCell.removeClass('hide'); } );
          ipNetnameCell.on('click', function(e) { ipNetnameCell.addClass('hide'); ipCell.removeClass('hide'); } );
        }
        // construct first row
        row.append(pr[0]); pr.shift();
        row.append(asnCell);
        row.append(asDescrCell);
        row.append(ipCell);
        row.append(ipNetnameCell);
        appendRow();
        // costruct additional rows for additional protocols
        $.each(pr, function(pi, pe) {
          row.append(pr[0]);
          appendRow();
        });
      });
      // append successful-but-unused Happy Eyeballs connections: a connection of
      // that family/IP was established during the race but not used to serve any
      // resource (so its IP is not in the regular IP list). Shown greyed with an
      // "OK/unused" badge, mirroring the DNS "AAAA" badge.
      const he = info.happy_eyeballs;
      if (he && he.attempts && he.attempts.length) {
        const unused = {};
        $.each(he.attempts, function(ai, a) {
          if (a.succeeded !== true || !a.ip) return;        // only established connections
          if (info.ips && info.ips[a.ip]) return;           // skip IPs already shown as used
          if (!unused[a.ip]) unused[a.ip] = [];
          if (a.protocol && unused[a.ip].indexOf(a.protocol) === -1) unused[a.ip].push(a.protocol);
        });
        Object.keys(unused).sort().forEach(function(ip) {
          // one sub-row per distinct protocol; put the transport (QUIC/TCP) in the
          // second protocol column with a '_' placeholder in the first (the ALPN/TLS
          // of an unused connection is not known), matching the normal-row convention
          let pr = (unused[ip].length ? unused[ip] : ['_']).map(function(proto) {
            return [$('<td class="protocol he-unused">').text('_'),
                    $('<td class="protocol he-unused">').text(proto)];
          });
          const span = pr.length;
          const asnCell       = $('<td>').attr('rowspan', span).addClass('as-number he-unused').text(' ');
          const asDescrCell   = $('<td>').attr('rowspan', span).addClass('as-descr he-unused').text(' ');
          // badge rides the always-visible IP cell (the netname column is hidden by default)
          const ipCell        = $('<td>').attr('rowspan', span).addClass('ip-address he-unused he-ok-unused').text(ip)
            .attr('title', 'Happy Eyeballs: connection established but not used to serve resources');
          const ipNetnameCell = $('<td>').attr('rowspan', span).addClass('ip-netname he-unused').text(' ');
          row.append(pr[0]); pr.shift();
          row.append(asnCell);
          row.append(asDescrCell);
          row.append(ipCell);
          row.append(ipNetnameCell);
          appendRow();
          $.each(pr, function(pi, pe) {
            row.append(pe);
            appendRow();
          });
        });
      }
      // render appendix with other per-host info
      const hostInfoDiv = $('<div>');
      row.addClass('host-info-block');
      row.addClass('hide');
      row.append($('<td colspan=8>').append(hostInfoDiv));
      if ((info.urls && info.urls.length) || Object.values(info.ips).some(ipInfo => ipInfo.urls && ipInfo.urls.length)) {
        hostInfoDiv.append('<strong>URLs</strong>');
        let urlList = $('<ul class="urls">');
        $.each(info.ips, function(ip, ipInfo) {
          $.each(ipInfo.urls, function(i, url) {
            urlList.append($('<li>').text(url));
          });
        });
        $.each(info.urls, function(i, url) {
          urlList.append($('<li>').text(url));
        });
        hostInfoDiv.append(urlList);
      }
      if (info.subject_alt_names && info.subject_alt_names.length) {
        hostInfoDiv.append('<strong>Subject Alt Names</strong>');
        const sanList = $('<ul class="subject-alts">');
        $.each(info.subject_alt_names, function(i, san) {
          sanList.append($('<li>').text(san));
        });
        hostInfoDiv.append(sanList);
      }
      hostsTableBlock.find('td.hostname').addClass('clickable').on('click', function(e) {
        row.toggle();
      });
      hostsTableBlock.append(row);
      // add block to the table
      hostsTable.append(hostsTableBlock);
    });
    // Show/hide DNS info based on availability and default
    hostsTable.find('.dns-status').toggleClass('hide', !hasDNSInfo);
    // Show/hide whois info based on availability and default
    hostsTable.find('.as-number').toggleClass('hide', !hasWhoisInfo);
    hostsTable.find('.as-descr').addClass('hide');
    hostsTable.find('.ip-netname').addClass('hide');
    // Show the hosts section
    hostsContainer.removeClass('template');
  }
}

/* Call API and fetch analysis */
async function analyzeURL(url, wait = 2, scoreboard_entry = false, screenshot = 'none', ext = null, whois = 'true') {
  // Generate new container
  const [domContainer, overview, domContainerId] = createResultsDomContainer(url);
  const loadingStatus = $('#results-template .overview .status.status-loading').clone();
  loadingStatus.appendTo(overview);
  domContainer[0].scrollIntoView({ behavior: 'smooth' });
  // Build API URL
  let apiUrl = getAPIBase() + `/url(${encodeURIComponent(url)})?wait=${wait}&scoreboard=${scoreboard_entry}&screenshot=${screenshot}&whois=${whois}`;
  if (ext && ext !== "(none)") apiUrl += `&ext=${encodeURIComponent(ext)}`;
  // Retry loop: use Refresh header from server, stop after serverMaxRetryTime
  const startTime = Date.now();
  const defaultDelay = 15;
  const progressBar = loadingStatus.find('progress.loading-progress');
  const timeDisplay = loadingStatus.find('span.placeholder');
  const phaseLog = loadingStatus.find('.phase-log');
  let serverProgress = 0;
  let serverUpdate = 0;
  let smoothedProgress = 0;
  const progressInterval = setInterval(function() {
    const elapsed = (Date.now() - startTime) / 1000;
    const linearProgress    = elapsed / 60;
    const logProgress       = Math.log1p(elapsed) / Math.log1p(serverMaxRetryTime);
    const targetProgress    = serverProgress + (1-serverProgress) * Math.min(linearProgress, logProgress);
    smoothedProgress  = Math.max(smoothedProgress, smoothedProgress + (targetProgress - smoothedProgress) * 0.02);
    progressBar.attr('value', smoothedProgress);
    timeDisplay.text(`${Math.round(elapsed)}s`);
  }, 20);
  function cleanup() {
    clearInterval(progressInterval);
    domContainer.find('.overview .status.status-loading').remove();
  }
  while (true) {
    try {
      const response = await fetch(apiUrl, { credentials: 'include' });
      if (response.status === 202) {
        const elapsed = (Date.now() - startTime) / 1000;
        if (elapsed >= serverMaxRetryTime) {
          cleanup();
          const errStatus = $('#results-template .overview .status.error').clone();
          errStatus.find('.placeholder').text(`Request timed out after ${Math.round(elapsed)}s. Server is still processing the request.`);
          errStatus.removeClass('template');
          overview.append(errStatus);
          return;
        }
        try {
          const body = await response.json();
          if (body.progress != null && Number(body.progress) > serverProgress) {
            serverUpdate = elapsed;
            serverProgress = Number(body.progress);
          }
          if (body.phase && body.phases_done) {
            phaseLog.empty();
            body.phases_done.forEach(ph => phaseLog.append($('<span class="phase-done">').text(`${ph} ✓`)));
            phaseLog.append($('<span class="phase-current">').text(`${body.phase} ⏳`));
          }
        } catch (e) {}
        const refreshHeader = response.headers.get('Refresh');
        const delay = refreshHeader ? parseFloat(refreshHeader) : defaultDelay;
        await new Promise(resolve => setTimeout(resolve, delay * 1000));
        continue;
      } else if (response.ok) {
        cleanup();
        const data = await response.json();
        renderData(data, domContainer, overview);
        return;
      } else {
        cleanup();
        const errStatus = $('#results-template .overview .status.error').clone();
        errStatus.find('.placeholder').text(`${response.status} ${response.statusText}`);
        try {
          const errorData = await response.json();
          if (errorData.error) {
            errStatus.find('.placeholder').text(`${errorData.error}`);
          }
        } catch (e) {}
        errStatus.removeClass('template');
        overview.append(errStatus);
        return;
      }
    } catch (error) {
      const elapsed = (Date.now() - startTime) / 1000;
      if (elapsed >= serverMaxRetryTime) {
        cleanup();
        const errStatus = $('#results-template .overview .status.error').clone();
        errStatus.find('.placeholder').text(`Network error after ${Math.round(elapsed)}s: ${error.message}`);
        overview.append(errStatus);
        return;
      }
      await new Promise(resolve => setTimeout(resolve, defaultDelay * 1000));
      continue;
    }
  }
}

/* Call API and fetch analysis report by report ID */
async function analyzeReport(report) {
  // Generate new container
  const [domContainer, overview, domContainerId] = createResultsDomContainer(report.substring(0, 25));
  const loadingStatus = $('#results-template .overview .status.status-loading').clone();
  loadingStatus.appendTo(overview);
  domContainer[0].scrollIntoView({ behavior: 'smooth' });
  // Fetch report data
  reportUrl = srvArchiveLinkTemplate(report);
  try {
    const response = await fetch(reportUrl, { credentials: 'include' });
    if (response.ok) {
      // Success - process the response
      domContainer.find('.overview .status.status-loading').remove();
      const data = await response.json();
      renderData(data, domContainer, overview);
    } else {
      // HTTP error
      domContainer.find('.overview .status.status-loading').remove();
      const errStatus = $('#results-template .overview .status.error').clone();
      errStatus.find('.placeholder').text(`${response.status} ${response.statusText}`);
      errStatus.removeClass('template');
      overview.append(errStatus);
    }
  } catch (error) {
      domContainer.find('.overview .status.status-loading').remove();
      const errStatus = $('#results-template .overview .status.error').clone();
      errStatus.find('.placeholder').text(`${response.status} ${response.statusText}`);
      errStatus.removeClass('template');
      overview.append(errStatus);
  }
}

/* Open a folded unbound trace viewer in a new window */
function showUnboundTrace(hostname, traceB64) {
  const text = atob(traceB64);
  const lines = text.split('\n');
  const ITER_RE   = /^\[(\d+)\] iter_handle processing q with state (.+)$/;
  const SEND_RE   = /^\[(\d+)\] sending query: (.+)$/;
  const ANSWER_RE = /^\[(\d+)\] answer cb$/;
  const RESP_RE   = /^\[(\d+)\] response for (.+)$/;

  // Split trace into sections, starting a new one at each iter_handle, sending query, or answer cb line
  const sections = [];
  let cur = { label: 'Initialization', state: 'init', open: false, lines: [] };
  for (let i = 0; i < lines.length; i++) {
    const mIter   = lines[i].match(ITER_RE);
    const mSend   = !mIter && lines[i].match(SEND_RE);
    const mAnswer = !mIter && !mSend && lines[i].match(ANSWER_RE);
    if (mIter) {
      sections.push(cur);
      const ts = mIter[1], state = mIter[2].trim();
      const nextLine = (lines[i + 1] || '').replace(/^\s*\[\d+\]\s*/, '').trim();
      cur = { label: `[${ts}] ${state} — ${nextLine}`, state, open: state === 'QUERY TARGETS STATE', lines: [lines[i]] };
    } else if (mSend) {
      sections.push(cur);
      const ts = mSend[1], query = mSend[2].trim();
      cur = { label: `[${ts}] sending query: ${query}`, state: 'send', open: false, lines: [lines[i]] };
    } else if (mAnswer) {
      sections.push(cur);
      const ts = mAnswer[1];
      // scan forward for the "response for" line (arrives ~15 lines later, before the next section boundary)
      let respFor = '';
      for (let j = i + 1; j < Math.min(i + 50, lines.length); j++) {
        if (lines[j].match(ITER_RE) || lines[j].match(SEND_RE) || lines[j].match(ANSWER_RE)) break;
        const mResp = lines[j].match(RESP_RE);
        if (mResp) { respFor = mResp[2].trim(); break; }
      }
      const label = respFor ? `[${ts}] answer cb — response for ${respFor}` : `[${ts}] answer cb`;
      cur = { label, state: 'answer-cb', open: false, lines: [lines[i]] };
    } else {
      cur.lines.push(lines[i]);
    }
  }
  sections.push(cur);

  function sectionClass(state, label) {
    if (state === 'init')                  return 'tr-init-header';
    if (state.startsWith('INIT REQUEST'))  return 'tr-init';
    if (state.startsWith('QUERY TARGETS')) return 'tr-targets';
    if (state.startsWith('QUERY RESPONSE')) {
      if (label.includes('ANSWER'))        return 'tr-answer';
      if (label.includes('REFERRAL'))      return 'tr-referral';
      return 'tr-other';
    }
    if (state.startsWith('FINISHED'))      return 'tr-finished';
    if (state.startsWith('PRIME'))         return 'tr-prime';
    if (state === 'send')                  return 'tr-send';
    if (state === 'answer-cb')             return 'tr-answer-cb';
    return 'tr-other';
  }

  const win = window.open('', '_blank');
  const doc = win.document;
  doc.title = `Unbound trace: ${hostname}`;

  const css = `
    body { font-family: monospace; line-height: 1.4; background: #1a1a1a; color: #ccc; margin: 8px; }
    h1 { margin: 0 0 6px; }
    details { margin: 1px 0; border-left: 3px solid #333; }
    summary { cursor: pointer; padding: 2px 6px; list-style: none;
              white-space: nowrap; overflow: hidden; text-overflow: ellipsis; user-select: none; }
    summary::-webkit-details-marker { display: none; }
    summary::before { content: '▶ '; font-size: 9px; opacity: 0.6; }
    details[open] > summary::before { content: '▼ '; }
    pre { margin: 0; padding: 2px 6px 4px 18px; white-space: pre-wrap; word-break: break-all;
          font-size: small; border-top: 1px solid #2a2a2a; }
    .tr-init-header summary { color: #880; font-style: italic; }
    .tr-init        summary { color: #6ab0f5; }
    .tr-targets     summary { color: #eea; font-weight: bold; }
    .tr-answer      summary { color: #6ec87e; }
    .tr-referral    summary { color: #c8a030; }
    .tr-finished    summary { color: #6ec87e; }
    .tr-prime       summary { color: #888; }
    .tr-send        summary { color: #d4a030; }
    .tr-answer-cb   summary { color: #9ab8e0; }
    .tr-other       summary { color: #aaa; }
  `;
  // Load as a Blob-backed <link> rather than an inline <style> so the CSP can
  // drop style-src 'unsafe-inline'. The popup is same-origin (about:blank),
  // so it can read this origin's blob: URL, which style-src 'self' blob: allows.
  const style = doc.createElement('link');
  style.rel = 'stylesheet';
  style.href = URL.createObjectURL(new Blob([css], { type: 'text/css' }));
  doc.head.appendChild(style);

  const h1 = doc.createElement('h1');
  h1.textContent = `Unbound trace: ${hostname}`;
  doc.body.appendChild(h1);

  for (const sec of sections) {
    const details = doc.createElement('details');
    if (sec.open) details.setAttribute('open', '');
    details.className = sectionClass(sec.state, sec.label);

    const summary = doc.createElement('summary');
    summary.textContent = sec.label;
    details.appendChild(summary);

    const pre = doc.createElement('pre');
    pre.textContent = sec.lines.join('\n');
    details.appendChild(pre);

    doc.body.appendChild(details);
  }
}

/* Load and render scoreboard */
async function loadScoreboard(resultsLimit=undefined) {
  // Check if scoreboard is supported
  if (!srvSupportsScoreboard) {
    return;
  }
  // Fetch scoreboard data
  var scoreboardUrl = getAPIBase() + `/scoreboard`;
  if (resultsLimit) {
    scoreboardUrl = getAPIBase() + `/scoreboard?limit=${resultsLimit}`;
  }
  try {
    const response = await fetch(scoreboardUrl, { credentials: 'include' });
    if (response.ok) {
      // parse data
      const data = await response.json();
      $.each(data, function(idx, entry) {
        entry.ts = new Date(entry.ts);
      });
      if (data.length > 0) {
        console.log('Scoreboard loaded with', data.length, 'entries');
        // Fix old scoreboard entries without domain field
        $.each(data, function(idx, entry) {
          if (!entry.domain) {
            try {
              entry.domain = new URL(entry.url).hostname.split('.').slice(-2).join('.');
            } catch (e) {
              entry.domain = '_invalid';
            }
          }
        });
        // set results limit if undefined
        if(!resultsLimit) {
          resultsLimit = data.length;
        }
        // Sort data by score (by timestamp, newest first, and then URL as tiebreaker)
        data.sort(function(a, b) {
          var score = -compareScoreboardEntries(a, b, 'ts');
          if (score !== 0) return score;
          var score = compareScoreboardEntries(a, b, 'url');
          if (score !== 0) return score;
          return 0;
        });
        // Render scoreboard
        renderScoreboard(data, resultsLimit);
        // Add sorting functionality to table headers
        $('#scoreboard th.sortable').off('click').on('click', function() {
          const column = $(this).data('sort');
          const reverse = $(this).hasClass('sorted-ascending');
          $('#scoreboard th.sortable').removeClass('sorted-ascending sorted-descending');
          if (reverse) {
            $(this).addClass('sorted-descending');
          } else {
            $(this).addClass('sorted-ascending');
          }
          data.sort(function(a, b) {
            var score = compareScoreboardEntries(a, b, column);
            if (reverse) return -score;
            return score;
          });
          renderScoreboard(data, resultsLimit);
        });
        // Dedup checkbox
        $('#scoreboard-dedup').off('change').on('change', function() {
          renderScoreboard(data, resultsLimit);
        });
      } else {
        console.log('No scoreboard entries available');
      }
    } else {
      console.error('Failed to fetch scoreboard:', response.status, response.statusText);
    }
  } catch (error) {
    console.error('Error loading scoreboard:', error);
  }
}

/* Compare two scoreboard entries by given column */
function compareScoreboardEntries(a, b, column) {
    switch(column) {
        case 'ipv6_only_score':
            if (a.ipv6_only_score < b.ipv6_only_score) return -1;
            if (a.ipv6_only_score > b.ipv6_only_score) return 1;
            return 0;
        case 'ts':
            if (a.ts < b.ts) return -1;
            if (a.ts > b.ts) return 1;
            return 0;
        case 'url':
            if ((r = a.domain.localeCompare(b.domain)) != 0 ) return r;
            return a.url.localeCompare(b.url);
        default:
            return 0;
    }
}

/* Render scoreboard data into the DOM */
function renderScoreboard(data, resultsLimit) {
  // prepare scoreboard container references
  const scoreboardContainer = $('#scoreboard');
  const scoreboardTableBody = scoreboardContainer.find('.scoreboard-table tbody');
  scoreboardTableBody.children('tr:not(.template)').remove();
  // optionally filter to newest entry per URL
  let displayData = data;
  if ($('#scoreboard-dedup').is(':checked')) {
    const seen = new Set();
    displayData = data.filter(function(entry) {
      if (seen.has(entry.url)) return false;
      seen.add(entry.url);
      return true;
    });
  }
  //render scoreboard entries
  $.each(displayData, function(idx, entry) {
    const row = scoreboardTableBody.find('tr.template').clone();
    row.removeClass('template');
    // Use ipv6_only_score instead of score
    const score = entry.ipv6_only_score;
    row.find('.scoreboard-ipv6only-score .percentage').text(`${(score * 100).toFixed(1)}%`);
    row.find('.scoreboard-ipv6only-score meter').attr('value', score);
    const resultLink = row.find('.scoreboard-target a');
    resultLink.attr('href', `#report:${entry.report_id}`);
    resultLink.text(entry.url);
    resultLink.attr('title', entry.url);
    resultLink.addClass('clickable')
    resultLink.on('click', async function(e) { e.preventDefault(); await analyzeReport(entry.report_id); window.location.hash = `report:${entry.report_id}`; });
    row.find('.scoreboard-timestamp').text(new Date(entry.ts).toLocaleString('en-UK', timeFormatOptions));
    scoreboardTableBody.append(row);
  });
  /* Load more button */
  if (data.length < resultsLimit) {
    scoreboardContainer.find('#scoreboard-load-more').addClass('hide');
  } else {
    scoreboardContainer.find('#scoreboard-load-more').removeClass('hide');
    scoreboardContainer.find('#scoreboard-load-more').off('click').on('click', async function(e) {
      e.preventDefault();
      await loadScoreboard(resultsLimit * 2);
    });
  }
  scoreboardContainer.removeClass('template');
}

/* Allow to load saved json dumps or css stylesheets by dropping them somewhere on the browser window */
function handleDrop(event) {
  $.each(event.dataTransfer.files, function(i, file) {
    if (file.type === 'application/json') {
      const reader = new FileReader();
      reader.onload = function(e) {
        let jsonData;
        try {
          jsonData = JSON.parse(e.target.result);
          const [domContainer, overview, domContainerId] = createResultsDomContainer('Dropped URL');
          renderData(jsonData, domContainer, overview, null);
        } catch (e) {
          alert('Invalid JSON data dropped. Only IPv6 Web Resource Checker JSON dumps can be rendered!');
        }
      };
      reader.readAsText(file);
    } else if (file.type === 'text/css' || file.name.endsWith('.css')) {
      const reader = new FileReader();
      reader.onload = function(e) {
        // Apply dropped CSS as a Blob-backed same-origin stylesheet instead of an
        // inline <style>, so the CSP needs style-src 'self' blob: (not 'unsafe-inline').
        // This also blocks CSS-based exfiltration: external @import (style-src) and
        // background url() (img-src) in the dropped file are no longer allowed.
        const blob = new Blob([e.target.result], { type: 'text/css' });
        $('<link rel="stylesheet">').attr('href', URL.createObjectURL(blob)).appendTo('head');
      };
      reader.readAsText(file);
    } else {
      alert('Only IPv6 Web Resource Checker JSON dumps or CSS stylesheets can be dropped here!');
    }
  });
}
    
/* Handle form submission for URL analysis */
function handleFormSubmit(e) {
  const urlInput = $('#urlInput');
  let url = urlInput.val().trim();

  // Add https:// if no scheme is present
  if (url && !url.match(/^[a-z][a-z0-9+.-]*:\/\//i)) {
    url = 'https://' + url;
    urlInput.val(url);
  }

  // Validate; use setCustomValidity so our message always wins over browser quirks
  let parsed;
  try { parsed = new URL(url); } catch (_) { parsed = null; }
  if (!parsed) {
    urlInput[0].setCustomValidity('Please enter a valid URL.');
    urlInput[0].reportValidity();
  } else if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    urlInput[0].setCustomValidity(`Scheme "${parsed.protocol.replace(':', '')}" is not supported. Use http or https.`);
    urlInput[0].reportValidity();
  } else {
    urlInput[0].setCustomValidity('');
    analyzeURL(url, parseFloat($('#waitTime').val()), $('#scoreboardSwitch').is(':checked'), $('#screenshotSelect').val(), $('#extensionSelect').val(), $('#whoisLookup').is(':checked'));
    urlInput.val('');
    // $('#scoreboard').addClass('hide');
  }
}

/* Handle URL anchors for direct loading of reports, URLs or the scoreboard */
function handleAnchor(anchor) {
  if (!anchor || anchor.length < 1) { return false; }
  const verb = anchor[0];
  const target = anchor[1]
  if (verb.toLowerCase() === 'url' && target) {
    $('#input').hide();
    analyzeURL(decodeURIComponent(target));
    return true;
  } else if (verb.toLowerCase() === 'report' && target) {
    $('#input').hide();
    srvSupportsArchiveLinks = true; // assume archive link support for direct report loading
    analyzeReport(target)
    return true;
  } else if (verb.toLowerCase() === 'scoreboard') {
    loadScoreboard(parseInt(target) || undefined);
    return true;
  } else {
    return false;
  }
}

/* Load server config and register callbacks */ 
$(async function() {
  // Drag and drop support
  document.body.ondragover = function(e) { e.preventDefault(); }
  document.body.ondrop = function(e) { e.preventDefault(); handleDrop(e); };
  // Hide-button handler (delegated so it covers cloned template instances;
  // replaces inline onclick= so the CSP can drop script-src 'unsafe-inline')
  $(document).on('click', '.hide-button', function() {
    $(this).closest('.contents-container').hide();
  });
  // URL submission handler
  $('#urlForm').on('submit', function(e) { e.preventDefault(); handleFormSubmit(e); });
  // Load server config and enable features
  s = await loadSrvConfig();
  if (!s) { return; }
  // Check for URL anchor and analyze it if present
  const anchor = document.URL.split('#')[1];
  if (!anchor || !handleAnchor(anchor.split(':'))) {
    // enable scoreboard
    loadScoreboard();
    // show input form and add handlers
    $('#input').removeClass('template');
  }
});
