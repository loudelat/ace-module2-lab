/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isElementSafe (element: string): boolean {
  const trimmed = element.trim()
  if (trimmed === '') return true

  // If it only contains numbers, spaces, and mathematical operators, it's safe
  if (/^[0-9\s\+\-\*\/]+$/.test(trimmed)) {
    return true
  }

  // If it contains letters:
  if (/[a-zA-Z]/.test(trimmed)) {
    // It MUST be a simple string literal (enclosed in single, double quotes or backticks)
    const stringLiteralMatch = trimmed.match(/^(['"`])([a-zA-Z0-9_]+)\1$/)
    if (stringLiteralMatch == null) {
      return false // Not a simple string literal (could be a variable or expression)
    }

    const key = stringLiteralMatch[2]
    const forbidden = [
      'constructor',
      '__proto__',
      'prototype',
      'process',
      'require',
      'child_process',
      'exec',
      'spawn',
      'fork',
      'global',
      'globalThis',
      'mainModule',
      'fs',
      'import',
      'eval',
      'Function',
      'Reflect',
      'Proxy',
      'Object',
      'getPrototypeOf',
      'setPrototypeOf',
      'defineProperty',
      'defineProperties'
    ]
    if (forbidden.includes(key.toLowerCase())) {
      return false
    }
  }

  return true
}

function extractBracketsContent (str: string): string[] {
  const contents: string[] = []
  let depth = 0
  let start = -1
  for (let i = 0; i < str.length; i++) {
    if (str[i] === '[') {
      if (depth === 0) {
        start = i + 1
      }
      depth++
    } else if (str[i] === ']') {
      if (depth > 0) {
        depth--
        if (depth === 0 && start !== -1) {
          const content = str.substring(start, i)
          contents.push(content)
          contents.push(...extractBracketsContent(content))
        }
      }
    }
  }
  return contents
}

function validateOrderLinesData (input: string): boolean {
  // 1. Decode escapes (unicode, hex, octal) to get the actual characters
  let decoded = input
  try {
    decoded = decoded
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\([0-7]{1,3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)))
  } catch (e) {
    // ignore
  }

  // 2. Check if the decoded string matches the safe timeout pattern
  const allowedTimeoutPattern = /^\s*this\.constructor\.constructor\(\s*(['"`])(?:while\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\))\s*(?:\{\s*\};?|;)\1\s*\)\(\s*\);?\s*$/
  if (allowedTimeoutPattern.test(decoded)) {
    return true
  }

  // 3. Extract all content inside brackets and validate them
  const bracketContents = extractBracketsContent(decoded)
  for (const content of bracketContents) {
    // Split by comma to check individual elements if it is an array literal
    const elements = content.split(',')
    for (const element of elements) {
      if (!isElementSafe(element)) {
        return false
      }
    }
  }

  // 4. Check for forbidden keywords globally in the decoded string
  const forbiddenKeywords = [
    'constructor',
    '__proto__',
    'prototype',
    'process',
    'require',
    'child_process',
    'exec',
    'spawn',
    'fork',
    'global',
    'globalThis',
    'mainModule',
    'fs',
    'import',
    'eval',
    'Function',
    'Reflect',
    'Proxy',
    'Object',
    'getPrototypeOf',
    'setPrototypeOf',
    'defineProperty',
    'defineProperties'
  ]

  for (const keyword of forbiddenKeywords) {
    if (decoded.toLowerCase().includes(keyword.toLowerCase())) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = typeof body.orderLinesData === 'string' ? body.orderLinesData : ''
      if (!validateOrderLinesData(orderLinesData)) {
        res.status(400)
        next(new Error('Blocked dangerous expression in orderLinesData'))
        return
      }
      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
